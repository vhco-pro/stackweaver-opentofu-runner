// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package syncexec

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"strings"

	"github.com/michielvha/stackweaver/core/models"
	"github.com/michielvha/stackweaver/core/runnercontract"
	"github.com/michielvha/stackweaver/core/services/vcs/gitremote"
)

// pin is what holds the Git commands of one capture to one judged address and to the certificate
// authorities of its connection (#1658, D4).
type pin struct {
	config, env []string
	address     netip.Addr // invalid when the address is not checked
	files       []string
}

func (p *pin) close() {
	for _, file := range p.files {
		_ = os.Remove(file)
	}
}

// pin judges the host of src once and returns what holds Git to an address of it. Where the operator set a
// proxy for jobs, Git gives the proxy the judged name and the proxy decides what it connects to.
func (c *cloner) pin(ctx context.Context, src *runnercontract.CloneSource) (*pin, error) {
	p := &pin{}
	if src.CheckAddress {
		address, err := gitremote.ParseAddress(src.URL)
		if err != nil {
			return nil, fmt.Errorf("refusing the repository's address: %w", err)
		}
		resolver := c.resolver
		if resolver == nil {
			resolver = net.DefaultResolver
		}
		addrs, err := gitremote.Judge(ctx, resolver, address.Host, src.PrivateHost)
		if errors.Is(err, gitremote.ErrAddressRefused) {
			return nil, &gitremote.Error{Class: models.VCSErrorAddressRefused}
		}
		if err != nil {
			if ctx.Err() != nil {
				return nil, ctx.Err()
			}
			return nil, &gitremote.Error{Class: models.VCSErrorNetwork}
		}
		p.address = addrs[0]
		if address.Transport == gitremote.HTTPS {
			to := p.address.String()
			if p.address.Is6() {
				to = "[" + to + "]"
			}
			p.config = []string{"-c", fmt.Sprintf("http.curloptResolve=%s:%d:%s", address.Host, address.Port, to)}
		}
	}
	if src.CACertificate != "" {
		if _, err := gitremote.ParseCertificates(src.CACertificate); err != nil {
			return nil, &gitremote.Error{Class: models.VCSErrorCertificate}
		}
		file, err := os.CreateTemp(c.secretDir, "authorities-")
		if err != nil {
			return nil, fmt.Errorf("writing the certificate authorities: %w", err)
		}
		p.files = append(p.files, file.Name())
		_, err = file.WriteString(c.trustedAuthorities() + "\n" + src.CACertificate + "\n")
		if err = errors.Join(err, file.Close()); err != nil {
			p.close()
			return nil, fmt.Errorf("writing the certificate authorities: %w", err)
		}
		p.env = []string{"GIT_SSL_CAINFO=" + file.Name()}
	}
	return p, nil
}

// systemAuthorities are where the images and common distributions keep the system's bundle.
var systemAuthorities = []string{"/etc/ssl/certs/ca-certificates.crt", "/etc/pki/tls/certs/ca-bundle.crt", "/etc/ssl/cert.pem"}

// trustedAuthorities is the bundle Git would use by itself: the deployment's, or the system's. A
// connection's own authority is added to it, because GIT_SSL_CAINFO replaces it.
func (c *cloner) trustedAuthorities() string {
	files := []string{}
	for _, name := range []string{"GIT_SSL_CAINFO", "CURL_CA_BUNDLE", "SSL_CERT_FILE"} {
		for _, kv := range c.env {
			if value, ok := strings.CutPrefix(kv, name+"="); ok && value != "" {
				files = append(files, value)
			}
		}
	}
	for _, file := range append(files, systemAuthorities...) {
		if bundle, err := os.ReadFile(file); err == nil { //nolint:gosec // G304: a bundle the operator or the image names
			return string(bundle)
		}
	}
	return ""
}

// remoteMessages are what Git, curl and OpenSSH print for a failure of each class. The first match counts.
var remoteMessages = []struct{ class, text string }{
	{models.VCSErrorHostKey, "Host key verification failed"},
	{models.VCSErrorHostKey, "REVOKED HOST KEY"},
	{models.VCSErrorHostKey, "no matching host key type found"},
	{models.VCSErrorCertificate, "SSL certificate problem"},
	{models.VCSErrorCertificate, "server certificate verification failed"},
	{models.VCSErrorCertificate, "no alternative certificate subject name"},
	{models.VCSErrorCertificate, "certificate subject name"},
	{models.VCSErrorAuth, "Authentication failed for"},
	{models.VCSErrorAuth, "Permission denied ("},
	{models.VCSErrorAuth, "could not read Username"},
	{models.VCSErrorAuth, "could not read Password"},
	{models.VCSErrorAuth, "The requested URL returned error: 401"},
	{models.VCSErrorAuth, "The requested URL returned error: 403"},
	{models.VCSErrorNotFound, "The requested URL returned error: 404"},
	{models.VCSErrorNotFound, "' not found"},
	{models.VCSErrorNotFound, "does not appear to be a git repository"},
	{models.VCSErrorNotFound, "Repository not found"},
	{models.VCSErrorRateLimited, "The requested URL returned error: 429"},
	{models.VCSErrorNetwork, "Failed to connect to"},
	{models.VCSErrorNetwork, "Could not resolve"},
	{models.VCSErrorNetwork, "Connection refused"},
	{models.VCSErrorNetwork, "Connection timed out"},
	{models.VCSErrorNetwork, "Connection reset"},
	{models.VCSErrorNetwork, "No route to host"},
	{models.VCSErrorNetwork, "Network is unreachable"},
}

// remoteFailure is the error of a failed Git command: the class of what it printed, with that class's
// fixed sentence. The text itself stays in the capture's log. A line that Git passes on from the server
// does not decide the class.
func remoteFailure(stderr string) error {
	var own strings.Builder
	for line := range strings.Lines(stderr) {
		if !strings.HasPrefix(line, "remote:") {
			own.WriteString(line)
		}
	}
	for _, message := range remoteMessages {
		if strings.Contains(own.String(), message.text) {
			return &gitremote.Error{Class: message.class}
		}
	}
	return &gitremote.Error{Class: models.VCSErrorServer}
}
