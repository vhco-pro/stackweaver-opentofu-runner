# Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

"""Keep the configuration of an inventory plugin to data in a sync: its templates read no file and no
variable of the process, and nothing starts a program. Python loads this file as sitecustomize.

Every plugin is refused unless KINDS allows it: the lookups, filters and tests a template can name, and
the cache an option can name. A template loads no other template, and reaches no internal attribute of
Python. Python itself loads no pickled object, which could run code."""

import os
import re
import sys

# The lookups that only work on the values they are given, or on the inventory itself.
LOOKUPS = {
    "dict", "indexed_items", "inventory_hostnames", "items", "list", "nested", "random_choice",
    "sequence", "subelements", "together", "varnames", "vars",
}
# The filters of Jinja and ansible-core, without those that read the process's variables or the file
# system: expandvars, expanduser, realpath and fileglob.
FILTERS = set(
    """
    abs attr batch capitalize center count d default dictsort e escape filesizeformat first float
    forceescape format groupby indent int items join last length list lower map max min pprint random
    reject rejectattr replace reverse round safe select selectattr slice sort string striptags sum title
    tojson trim truncate unique upper urlencode urlize wordcount wordwrap xmlattr
    b64decode b64encode basename bool checksum combinations combine comment commonpath dict2items
    difference dirname extract flatten from_json from_yaml from_yaml_all hash human_readable human_to_bytes
    intersect items2dict log mandatory md5 normpath password_hash path_join permutations pow product quote
    regex_escape regex_findall regex_replace regex_search rekey_on_member relpath root sha1 shuffle split
    splitext strftime subelements symmetric_difference ternary to_datetime to_json to_nice_json to_nice_yaml
    to_uuid to_yaml type_debug union unvault urldecode urlsplit vault win_basename win_dirname
    win_splitdrive zip zip_longest
    """.split()
)
# The tests of Jinja and ansible-core, without those that look at the file system.
TESTS = set(
    """
    != < <= == > >= boolean callable defined divisibleby eq equalto escaped even false filter float ge
    greaterthan gt in integer iterable le lessthan lower lt mapping ne none number odd sameas sequence
    string test true undefined upper
    abs all any change changed contains failed failure falsy finished is_abs isnan issubset issuperset match
    nan reachable regex search skip skipped started subset succeeded success successful superset timedout
    truthy unreachable uri url urn vault_encrypted version version_compare
    """.split()
)
ADDRESSES = """
    cidr_merge hwaddr ip4_hex ipaddr ipmath ipsubnet ipv4 ipv6 ipwrap macaddr network_in_network
    network_in_usable next_nth_usable nthhost previous_nth_usable reduce_on_network slaac usable_range
    """
# The filters and tests of collections, by full name. Before a name is added, its source is read: it
# opens no file that the configuration names, starts no program and renders no template.
COLLECTION_FILTERS = {
    f"{collection}.{name}"
    for collection, names in {
        "ansible.utils": ADDRESSES
        + "consolidate index_of ipcut ipv6form keep_keys param_list_compare remove_keys replace_keys to_paths",
        # The names these filters had before they moved to ansible.utils.
        "ansible.netcommon": ADDRESSES,
        "community.general": """
            counter crc32 dict dict_kv from_csv from_ini groupby_as_dict json_query keep_keys lists_difference
            lists_intersect lists_mergeby lists_symmetric_difference lists_union random_mac remove_keys
            replace_keys to_days to_hours to_milliseconds to_minutes to_months to_seconds to_time_unit to_weeks
            to_years unicode_normalize version_sort
            """,
        "community.dns": "get_public_suffix get_registrable_domain remove_public_suffix remove_registrable_domain",
        "microsoft.ad": "as_datetime as_guid as_sid dn_escape parse_dn split_dn",
    }.items()
    for name in names.split()
}
COLLECTION_TESTS = {
    "ansible.utils." + name
    for name in """
    in_any_network in_network in_one_network ip ip_address ipv4 ipv4_address ipv4_hostmask ipv4_netmask ipv6
    ipv6_address ipv6_ipv4_mapped ipv6_sixtofour ipv6_teredo loopback mac multicast private public reserved
    subnet_of supernet_of unspecified
    """.split()
}
ANY = None
# What a sync may load of every kind of plugin Ansible has, by the name of its loader. A kind that is not
# here, which a later Ansible may add, is refused whole.
KINDS = {
    "lookup": (LOOKUPS,),
    "filter": (FILTERS, COLLECTION_FILTERS),
    "test": (TESTS, COLLECTION_TESTS),
    # The option cache_plugin names one. The others keep files or a connection, and read what the repository
    # holds: with pickle, code.
    "cache": ({"memory"},),
    # What a sync is for. The names are those of installed plugins, never of a file in the repository.
    "inventory": ANY,
    # group_vars and host_vars. Only a setting of the operator names these plugins, not the configuration.
    "vars": ANY,
    # The shared documentation of a plugin, named in its own source. It defines the plugin's options.
    "fragment": ANY,
    # These connect to hosts, run tasks or show their results, which a sync does not do.
    "action": (set(),),
    "become": (set(),),
    "callback": (set(),),
    "cliconf": (set(),),
    "connection": (set(),),
    "httpapi": (set(),),
    "module": (set(),),
    "module_utils": (set(),),
    "netconf": (set(),),
    "ps_module_utils": (set(),),
    "shell": (set(),),
    "strategy": (set(),),
    "terminal": (set(),),
}
PROGRAMS = {"subprocess.Popen", "os.system", "os.exec", "os.posix_spawn", "os.spawn", "pty.spawn"}

source = None


def allowed(name, core, collections=frozenset()):
    """Whether name is listed. Ansible still finds some filters that moved to a collection by their
    short name."""
    for prefix in ("ansible.builtin.", "ansible.legacy."):
        name = name.removeprefix(prefix)
    if "." in name:
        return name in collections
    return name in core or any(full.endswith("." + name) for full in collections)


def uses(kind, name):
    """A pattern for the places of an expression that use name."""
    n = re.escape(name)
    if kind == "lookup":
        return rf"\b(?:lookup|query|q)\(\s*['\"]{n}['\"]"
    if kind == "filter":
        return rf"\|\s*{n}(?![\w.])|['\"]{n}['\"]"
    if kind == "test":
        return rf"\bis\s+(?:not\s+)?{n}(?![\w.])|['\"]{n}['\"]"
    if kind == "template":
        return r"\{%[-+]?\s*(?:include|import|extends|from)\b"
    return rf"(?<!\w){n}(?!\w)"


def keys_of(kind, name):
    """Where the inventory file being read uses name, such as compose.address: every place."""
    import yaml

    pattern = re.compile(uses(kind, name))

    def walk(value, path):
        if isinstance(value, str):
            if path and pattern.search(value):
                yield path
        elif isinstance(value, dict):
            for k, v in value.items():
                yield from walk(v, [*path, str(k)])
        elif isinstance(value, list):
            for k, v in enumerate(value):
                yield from walk(v, [*path, str(k)])

    try:
        with open(source, encoding="utf-8") as f:
            return [".".join(path) for path in walk(yaml.safe_load(f), [])]
    except Exception:
        return []


def refuse(kind, name):
    where = os.path.basename(str(source)) if source else "the inventory"
    keys = keys_of(kind, name) if source else []
    if len(keys) == 1:
        where += f", key {keys[0]}"
    elif not keys:  # the name is put together, or a variable of another file holds the template
        where += " or a variable it uses"
    hint = "Write the value in the file, or use a filter or variable that needs no file, environment or program."
    if kind == "lookup" and name.rpartition(".")[2] == "env":
        hint = (
            "For a sign-in, select a credential on the inventory or its source, or leave the option out when "
            "the plugin reads a variable of its own."
        )
    if kind == "cache plugin":
        hint = "Remove cache_plugin and the options that belong to it: a sync always reads the source itself."
    # SystemExit, because Ansible turns an exception into a warning when strict is off.
    raise SystemExit(
        f"{where}: the {kind} {name} is not available in an inventory sync. {hint}"
    )


def template_environment():
    """The Jinja environment of Ansible's templates."""
    try:
        from ansible._internal._templating._jinja_bits import AnsibleEnvironment
    except ImportError:  # ansible-core before 2.19
        from ansible.template import AnsibleEnvironment
    return AnsibleEnvironment


def close_environment():
    """Keep templates inside Jinja's sandbox, which ansible-core has only since 2.19, and off the file
    system."""
    import jinja2
    from jinja2.sandbox import SandboxedEnvironment, SandboxedFormatter

    environment = template_environment()
    if not issubclass(environment, SandboxedEnvironment):
        for name, value in vars(SandboxedEnvironment).items():
            if not name.startswith("__"):
                setattr(environment, name, value)

    def is_safe_attribute(self, obj, attr, value):
        # The guard below answers these. Before 3.1.6, Jinja's attr filter goes around it and asks only here.
        if isinstance(obj, str) and attr in ("format", "format_map"):
            return False
        # Ansible allows these on numbers. It also has a setting that allows every attribute.
        if isinstance(obj, int) and attr in {"__and__", "__lshift__", "__or__", "__rshift__", "__xor__"}:
            return True
        return SandboxedEnvironment.is_safe_attribute(self, obj, attr, value)

    def guard(get):
        def get_attribute(self, obj, name):
            # str.format reads attributes of its arguments. Ansible's getattr leaves out the sandboxed form.
            if isinstance(obj, str) and isinstance(name, str) and name in ("format", "format_map"):
                def formatted(*args, **kwargs):
                    if name == "format_map":
                        args, kwargs = (), args[0]
                    return SandboxedFormatter(self).vformat(str(obj), args, kwargs)

                return formatted
            return get(self, obj, name)

        return get_attribute

    environment.is_safe_attribute = is_safe_attribute
    environment.unsafe_undefined = lambda self, obj, attribute: refuse("attribute", str(attribute))
    environment.getattr = guard(environment.getattr)
    environment.getitem = guard(environment.getitem)

    # What include, import, from and extends call.
    def no_template(self, name, *args, **kwargs):
        refuse("template", str(name))

    jinja2.Environment.get_template = no_template
    jinja2.Environment.select_template = no_template


def install_rules():
    from ansible.inventory.manager import InventoryManager
    from ansible.plugins import loader

    def guard(plugins, kind, lists):
        load = plugins.get_with_context

        def get_with_context(name, *args, **kwargs):
            if not allowed(str(name), *lists):
                refuse(kind, str(name))
            return load(name, *args, **kwargs)

        plugins.get_with_context = get_with_context

    for name, plugins in vars(loader).items():
        if not isinstance(plugins, loader.PluginLoader):
            continue
        kind = name.removesuffix("_loader")
        lists = KINDS.get(kind, (set(),))
        if lists is not ANY:
            guard(plugins, kind if kind in ("lookup", "filter", "test") else f"{kind.replace('_', ' ')} plugin", lists)
    close_environment()

    # Ansible expands variables in every option that is a path, and an error would show the value.
    os.path.expandvars = lambda path: path

    parse_source = InventoryManager.parse_source

    def parse(self, path, *args, **kwargs):
        global source
        source = path
        return parse_source(self, path, *args, **kwargs)

    InventoryManager.parse_source = parse

    def stop(message):
        # Printed too, because a cloud library may report only that it found no sign-in.
        os.write(2, f"{message}\n".encode())
        # An OSError, because Python's own libraries look for programs and do without them.
        raise PermissionError(message)

    def no_program(program, *args):
        if isinstance(program, bytes):
            program = os.fsdecode(program)
        stop(f"an inventory sync does not start programs ({os.path.basename(str(program))})")

    def audit(event, args):
        if event in PROGRAMS:
            no_program(args[0] if args else "")
        elif event == "pickle.find_class":
            stop(f"an inventory sync does not load pickled Python objects ({args[0]}.{args[1]})")

    sys.addaudithook(audit)

    # Python opens file:// like an address on the network, so the address of a server could name any file.
    from urllib.request import FileHandler

    FileHandler.file_open = lambda self, request: stop("an inventory sync opens no file:// address")

    # A copy of this process keeps these rules. Since Python 3.14 the default is a new Python, which a lock or a
    # pool of threads starts too.
    import multiprocessing

    multiprocessing.set_start_method("fork", force=True)

    # multiprocessing starts another Python with this and tells no audit hook. That process would run without
    # these rules.
    import _posixsubprocess

    _posixsubprocess.fork_exec = lambda args, *rest: no_program(args[0] if args else "")


try:
    # The executor sets a setting Ansible refuses, so that an Ansible started without these rules
    # stops. Ansible reads its settings when install_rules imports it.
    original = os.environ.pop("STACKWEAVER_INVENTORY_ORIGINAL_FORKS", "")
    os.environ.pop("ANSIBLE_FORKS", None)
    if original:
        os.environ["ANSIBLE_FORKS"] = original
    path = os.environ.pop("PYTHONPATH", "").partition(os.pathsep)[2]
    if path:
        os.environ["PYTHONPATH"] = path
    install_rules()
except BaseException as error:
    # Python otherwise reports an error in sitecustomize and continues.
    os.write(2, f"Loading the inventory rules failed: {error!r}\n".encode())
    os._exit(1)
