# Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.
"""Renders the injectors of a job's custom credentials (#991, D6): render_injectors.py INPUT RESULT.

Organizations write the templates, so they are rendered as AWX renders them, in Jinja's sandbox, and in a
process of their own that holds nothing but the credentials and whose memory is limited. It runs with the
Python that runs ansible-playbook: Python 3.9 and Jinja 3.0 and later.

RESULT gets the rendered values. Standard output gets one JSON object per line: each injector before it is
rendered, so that the executor can name it when this process is stopped, and the reason of a failure. Neither
holds a value of a credential, and the message of an exception can, so that is never repeated.
"""

import json
import os
import resource
import sys
from inspect import getattr_static
from types import SimpleNamespace

from jinja2 import StrictUndefined, TemplateSyntaxError, UndefinedError, meta, pass_environment
from jinja2.sandbox import ImmutableSandboxedEnvironment, SecurityError


class Refused(Exception):
    """A failure whose text holds no value of a credential."""


@pass_environment
def attribute(environment, value, name):
    """Jinja's attr filter as 3.1.6 has it: earlier ones reach str.format without the sandbox.

    The job image brings the Jinja, and an image of one's own can bring an older one. This filter and the
    sandbox tests of custom_credential_render_test.go passed with Jinja 3.0.3, 3.1.4, 3.1.5 and 3.1.6. Run
    them again with a version that is newer.
    """
    name = str(name)
    try:
        getattr_static(value, name)
    except AttributeError:
        if not hasattr(value, name):
            return environment.undefined(obj=value, name=name)
    return environment.getattr(value, name)


def ended(text):
    return text if not text or text.endswith("\n") else text + "\n"


def say(**line):
    print(json.dumps(line), flush=True)


def limit_memory(allowed):
    """Lets the process grow by allowed bytes. What it already maps differs a lot between systems."""
    with open("/proc/self/statm", encoding="ascii") as statm:
        limit = int(statm.read().split()[0]) * resource.getpagesize() + allowed
    hard = resource.getrlimit(resource.RLIMIT_AS)[1]
    if hard != resource.RLIM_INFINITY:
        limit = min(limit, hard)
    resource.setrlimit(resource.RLIMIT_AS, (limit, limit))


class Renderer:
    def __init__(self, limits):
        self.environment = ImmutableSandboxedEnvironment(undefined=StrictUndefined)
        self.environment.filters["attr"] = attribute
        self.max_value, self.left = limits["value"], limits["total"]

    def render(self, template, variables):
        try:
            compiled = self.environment.from_string(template)
        except TemplateSyntaxError as error:
            # The message quotes the template, which everyone who may read the type can read.
            raise Refused(f"its template has a syntax error on line {error.lineno}: {error.message}") from None
        parts, size = [], 0
        try:
            for part in compiled.generate(variables):
                size += len(part.encode("utf-8"))
                if size > self.max_value:
                    raise Refused(f"its value is larger than {self.max_value} bytes")
                if size > self.left:
                    raise Refused("the values of the job's credentials are too large together")
                parts.append(part)
        except SecurityError:
            raise Refused("its template does something that Jinja's sandbox does not allow") from None
        except UndefinedError:
            known = variables.keys() | self.environment.globals.keys()
            names = sorted(meta.find_undeclared_variables(self.environment.parse(template)) - known)
            raise Refused("its template uses something that is not defined" + (": " + ", ".join(names) if names else "")) from None
        self.left -= size
        return "".join(parts)

    def tree(self, value, variables, credential, injector):
        """Renders the texts of an extra variable, in lists and objects."""
        if isinstance(value, dict):
            return {name: self.tree(item, variables, credential, f"{injector}.{name}") for name, item in value.items()}
        if isinstance(value, list):
            return [self.tree(item, variables, credential, f"{injector}.{i}") for i, item in enumerate(value)]
        return self.injector(value, variables, credential, injector)

    def injector(self, template, variables, credential, injector):
        say(credential=credential, injector=injector)
        try:
            return self.render(template, variables)
        except Refused:
            raise
        except MemoryError:
            raise Refused("its template needs more memory than it may use") from None
        except Exception as error:  # an operation a value does not support, a division by zero
            raise Refused(f"its template could not be rendered ({type(error).__name__})") from None

    def credential(self, index, credential):
        # Every file has its path before any template is rendered, so that the files can name each other.
        namespace = SimpleNamespace()
        for name, path in credential["paths"].items():
            _, named, name = name.partition(".")
            if not named:
                namespace.filename = path
                continue
            if not hasattr(namespace, "filename"):
                namespace.filename = SimpleNamespace()
            setattr(namespace.filename, name, path)
        variables = {**credential["values"], "tower": namespace, "stackweaver": namespace}
        injectors = credential["injectors"]
        rendered = {}
        for kind in ("file", "env", "extra_vars"):
            given = variables
            if kind == "file":  # OpenSSH refuses a key file whose last line does not end
                given = {**variables, **{name: ended(variables[name]) for name in credential["keys"] or ()}}
            rendered[kind] = self.tree(injectors.get(kind) or {}, given, index, kind)
        return rendered


def main():
    # A crash leaves no copy of the credentials.
    resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
    with open(sys.argv[1], encoding="utf-8") as source:
        given = json.load(source)
    if sys.platform == "linux":
        limit_memory(given["limits"]["memory"])
    # The executor stops this process in time. This is for when the executor was killed.
    resource.setrlimit(resource.RLIMIT_CPU, (given["limits"]["cpu"], given["limits"]["cpu"]))
    renderer = Renderer(given["limits"])
    try:
        result = [renderer.credential(i, credential) for i, credential in enumerate(given["credentials"])]
    except Refused as error:
        say(refused=str(error))
        return
    with open(os.open(sys.argv[2], os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), "w", encoding="utf-8") as out:
        json.dump(result, out)
    say(rendered=True)


main()
