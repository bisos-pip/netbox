# -*- coding: utf-8 -*-

""" #+begin_org
* ~[Summary]~ :: =CS-Lib= The single source of the facts of this host's NetBox installation.
#+end_org """

""" #+begin_org
* [[elisp:(org-cycle)][| ~Description~ |]] :: Facts shared by netbox-sbom.pcs, netboxUsage-sbom.pcs, netboxAdmin.cs,
quickNetbox.cs, netbox-sysd.pcs, netbox-rq-sysd.pcs, netbox-here-dns.pcs and netbox-wvd.pcs: the account,
the isolated venv and its hash-pinned set, the instance root, the configuration and its secrets, the
EnvironmentFiles, the fqdn, the banna port, the database, Redis and the login.
** Pure: importing this module has no side effects and touches no host state.
** NetBox (DCIM/IPAM) is installed as a wheel from PyPI, in NetBox's "wheel mode": the code lives in the
venv, and an instance root (NETBOX_ROOT) holds conf/ (here a link to /etc/netbox), media/, scripts/,
reports/ and static/. In a rawBisosCbm materialization it is minimal: 2 gunicorn workers, one rq worker,
no plugins, no outbound calls (census and isolation settings).
** Login (rawBisos convention, insecure by design): admin / netbox.
** In BISOS, NetBox is the CMDB's read-only projection (bisos-pip/cmdb AI-WorkPlan.org): bisos.cmdb feeds it
from siteRegistrars and facter; changes are made in BISOS, not in NetBox.
** Status: Starting point.
** /[[elisp:(org-cycle)][| Planned Improvements |]]/ :
*** TODO The "secure it" layer: real passwords, HTTPS, listening beyond loopback.
#+end_org """

####+BEGIN: b:prog:file/proclamations :outLevel 1
""" #+begin_org
* *[[elisp:(org-cycle)][| Proclamations |]]* :: Libre-Halaal Software --- Part Of BISOS ---  Poly-COMEEGA Format.
** This is Libre-Halaal Software. © Neda Communications, Inc. Subject to AGPL.
** It is part of BISOS (ByStar Internet Services OS)
** Best read and edited  with Blee in Poly-COMEEGA (Polymode Colaborative Org-Mode Enhance Emacs Generalized Authorship)
#+end_org """
####+END:

####+BEGIN: b:prog:file/particulars :authors ("./inserts/authors-mb.org")
""" #+begin_org
* *[[elisp:(org-cycle)][| Particulars |]]* :: Authors, version
** This File: /bisos/git/bxRepos/bisos-pip/netbox/py3/bisos/netbox/netboxInfo.py
** Authors: Mohsen BANAN, http://mohsen.banan.1.byname.net/contact
#+end_org """
####+END:

import dataclasses
import difflib
import pathlib

from bisos.banna import tcpPorts as bannaTcpPorts


def _bannaPortNu(portName: str) -> int:
    """The registry, bisos.banna, is authoritative: never hardcode these ports."""
    return bannaTcpPorts.tcpPortsAssignedList.tcpPortsList[portName].portNu


@dataclasses.dataclass(frozen=True)
class NetboxInfo:
    """The facts of this host's NetBox installation. Built once, as netboxInfo below."""

    acctName: str = "netbox"

    # NetBox is an exception to asc, in a venv of its own under /bisos/venv/py3/isolated/.
    # Reason (2026-12-28): NetBox 4.7.8 pins Django 6.1.4, gunicorn 27.0.1 and PyYAML 6.0.5, while asc
    # has 6.1.3, 26.2.0 and 6.0.3; installing into asc would change them (the asc guard refuses).
    # Move back to asc, and delete this venv, when asc's versions and NetBox's pins agree.
    venv: pathlib.Path = pathlib.Path("/bisos/venv/py3/isolated/netbox")
    venvPython: str = "/usr/bin/python3.13"   # asc's base (asc/pyvenv.cfg)
    netboxVersion: str = "4.7.8"

    # The whole resolved set of netbox==4.7.8 (96 files), each sha256 checked against PyPI's published
    # digest. Binary wheels (CPython 3.13, x86_64): the set is for amd64 + Python 3.13 only.
    # psycopg-c is an sdist (NetBox pins psycopg[c,pool]): it is compiled, with --no-build-isolation,
    # against its build pins below (installed first, with wheel's own requirement, packaging, so that their
    # pip check passes), gcc, libpq-dev and python3.13-dev.
    reqsArch: str = "amd64"
    buildReqNames: tuple = ("setuptools", "wheel", "packaging")
    reqs: tuple = (
        ("asgiref", "3.14.0", "45b323f140cf35211151344b25541a7221a54ac103353dff0eb9ef3a70817bf9"),
        ("attrs", "26.1.0", "c647aa4a12dfbad9333ca4e71fe62ddc36f4e63b2d260a37a8b83d2f043ac309"),
        ("certifi", "2026.11.20", "7422df25243767b9877031a2248cb14d09ddac9beee846f4cef3d5c9191d488f"),
        ("cffi", "2.1.1", "a931079504ecc49efed7744c476a5c343a92fabf66dec2db95edb1b2fdc770e2"),
        ("charset-normalizer", "3.5.3", "656b9744bac4493561d28b56d7d646afd7a8471254ef7004d849aa8368020037"),
        ("click", "8.5.1", "8bb5376d2006950386f8c6427613334a2acadc5f559cb80e638d00b4df957e37"),
        ("colorama", "0.4.6", "4f1d9991f5acc0ca119f9d443620b77f9d6b33703e51011c16baf57afb285fc6"),
        ("croniter", "8.0.1", "cabb366b6f8b60d6951de25c0acfc66bb77055c38118de652f34d8c2093c6ae6"),
        ("cross-web", "0.9.0", "8138718f3eefd191e44c84d635ec69e5d119cb35bc8a84ec622a4f6506ff0fe2"),
        ("cryptography", "51.0.1", "17805e0fa1d90997b0841d4091e7f96b333af9ad5807f6dfee3ea2e630f5ed54"),
        ("defusedxml", "0.7.1", "a352e7e428770286cc899e2542b6cdaedb2b4953ff269a210103ec58f6198a61"),
        ("django", "6.1.4", "941282c664a01ab88c5d895c53ddcd30bb171df880a8f21cae526823ee6ce57b"),
        ("django-cors-headers", "4.9.0", "15c7f20727f90044dcee2216a9fd7303741a864865f0c3657e28b7056f61b449"),
        ("django-debug-toolbar", "9.0.0", "dd4c46764442f2f0f6df4cc82bd115c49f7c7b5fedbd3173d5cb65f5af34b0b7"),
        ("django-filter", "26.2", "df8f737841d6359df00b84dda9b5ab59067fe60292091f1bdae1e3e6281cedb0"),
        ("django-htmx", "1.29.0", "0ec5be1645ed71e6787bd75e0250624f00274ac3bb1730f07b6629a95688929b"),
        ("django-js-asset", "5.0.0", "d8de7e074dc8fa87e9354e642c0d78238f8967752a4617c2a2b9df752a86f5bf"),
        ("django-mptt", "0.18.0", "bfa3f01627e3966a1df901aeca74570a3e933e66809ebf58d9df673e63627afb"),
        ("django-pgware", "1.0.0", "658aba06d14e184b2a2e3895b1a1a179bc83cca75207da12ba2c6c2e956443db"),
        ("django-prometheus", "2.4.0", "5b46b5f07b02ba8dd7abdb03a3c39073e8fd9120e2293a1ecb949bbb865378ac"),
        ("django-redis", "7.0.0", "4b23aa6e0cd0937bb1242e9a463809e6004de3ca2150f34e986306bb6220d688"),
        ("django-rich", "2.2.0", "a0d2c916bd9750b6e9beb57407aef5e836c8705d7dbe9e4fd4725f7bbe41c407"),
        ("django-rq", "4.2.0", "1a41151c2830184939b043e541eca0667b635f3deddcd3452ce52348cf5bbc38"),
        ("django-storages", "1.14.6", "11b7b6200e1cb5ffcd9962bd3673a39c7d6a6109e8096f0e03d46fab3d3aabd9"),
        ("django-tables2", "3.0.1", "cfabaeeb4b5c4df0844ab0b3f634263deeb131ba2f3174fa5d3e15975047e881"),
        ("django-taggit", "7.0.0", "191dd89528f40a6109d1922f197885f25db3cd05b4280b6ec2a1e8e790c295b8"),
        ("django-timezone-field", "7.2.2", "30354d0f37462a0b9b5c289e271580a6be9b58dea30e7bf88435372882c8fa7a"),
        ("djangorestframework", "3.18.3", "8544bb674846731b1e3c9b309236ee1dc412905a0aa725be2ec193ca950a7d12"),
        ("drf-spectacular", "0.30.0", "006cf5921ebe20a9bd24f7c846261ebbf78780be5961b0d6e87afaa82afd62ff"),
        ("drf-spectacular-sidecar", "2026.10.1", "fe1d005d8ac9b5d0472f2fe5deeb2e7d6dcffaa24118044f22578b4b8c4b31f2"),
        ("feedparser", "6.0.14", "e35e3f760151b0c3b22cac9684155cae186a233e16c49bcbc6c49e91e3131137"),
        ("feedparser-sgmllib", "2.2.0", "291234ce8ef9c212f25736a006b38c2cda22efa06ac1b1965290c96cde32b19e"),
        ("ghp-import", "2.1.0", "8337dd7b50877f163d4c0289bc1f1c7f127550241988d568c1db512c4324a619"),
        ("graphql-core", "3.3.2", "d83f49ee18d2db89fb575dab6ffefa8aa1bf5f60dff8a6781db6f63420041348"),
        ("griffelib", "2.5.0", "585fde796d3766998962a7cf9b7f8c4764087b54d53d40a1100611456552c1c8"),
        ("gunicorn", "27.0.1", "378b26b9a38adcf4592f28828233c1716acc55e833ea06bf48719782efaa0d10"),
        ("idna", "3.22", "31a31af1332d71003834bba75d6ace36b5c68932a27e803d745d3fb0e78988e4"),
        ("inflection", "0.6.1", "5e42274ef4b166485d216e58972a06fd4e99bfcc6b4de24ae3ae00d7b0b033c3"),
        ("jinja2", "3.1.6", "85ece4451f492d0c13c5dd7c13a64681a86afae63a5f347908daf103ce6d2f67"),
        ("jsonschema", "4.26.0", "d489f15263b8d200f8387e64b4c3a75f06629559fb73deb8fdfb525f2dab50ce"),
        ("jsonschema-specifications", "2025.9.1", "98802fee3a11ee76ecaca44429fda8a41bff98b00a0f2838151b113f210cc6fe"),
        ("markdown", "3.11.4", "2e30b19cead1968f391206e184ca67dfe6805c2eb8f383fb07b4dc90f8288075"),
        ("markdown-it-py", "4.4.0", "54aabf22be5c222fb6267aa11bed4c616658c7cee1ba0dc9bd87a1e3258395ad"),
        ("markupsafe", "3.0.4", "434139499bb20b502ed3baa1f169e618f924a97e7a777fea1a49446d80106cf6"),
        ("mdurl", "0.1.2", "84008a41e51615a49fc9966191ff91509e3c40b939176e643fd50a5c2196b8f8"),
        ("mergedeep", "1.3.4", "70775750742b25c0d8f36c55aed03d24c3384d17c951b3175d898bd778ef0307"),
        ("mkdocs", "1.6.1", "db91759624d1647f3f34aa0c3f327dd2601beae39a366d6e064c03468d35c20e"),
        ("mkdocs-autorefs", "1.4.5", "68ee484e0800f3ba50cda1bc4a94293adbdfcc010243c322b3f5d66e15d06770"),
        ("mkdocs-get-deps", "0.2.2", "e7878cbeac04860b8b5e0ca31d3abad3df9411a75a32cde82f8e44b6c16ff650"),
        ("mkdocstrings", "1.0.8", "4b03ed2b863009f1153f0d04aacb22a85b92afc28a0636d85717c92eecca638c"),
        ("mkdocstrings-python", "2.0.12", "e9d2a8dde9adb48351a76f026a5e3cccfacd83b300a255b1e683f7876be70fb7"),
        ("netaddr", "1.3.0", "c2c6a8ebe5554ce33b7d5b3a306b71bbb373e000bbbf2350dd5213cc56e3dbbe"),
        ("netbox", "4.7.8", "4f0165cdf6991eee8591f26feb39f3baec76a8cdf7463c429406b51bf4232aa5"),
        ("nh3", "0.3.8", "3e97326a8c7b537b5583aad483f249d7c8d0398fbf7b61a995fc508ffdc0d2ee"),
        ("oauthlib", "4.0.1", "498a298876e996301950a5b053d12c31628bb7b895db03666430c69ce182eb61"),
        ("packaging", "26.4", "81383611a09c1bc0b08b76e0fd5829d7c6824c65b27a6aee339da133f4233ea2"),
        ("pathspec", "1.1.1", "a00ce642f577bf7f473932318056212bc4f8bfdf53128c78bbd5af0b9b20b189"),
        ("pillow", "13.0.0", "5f56499c1a74d2b862beb0c33b8016f99d095858455df9d21583bbbc1c15b582"),
        ("platformdirs", "4.16.0", "b1e850499b77dd0c1d949a34c72f54efa964c59e66eb94bcc9ea05ceeb33dc18"),
        ("prometheus-client", "0.27.0", "1698cdc725dec6256cc9e7080217907ac8dd6cc7fa580eefd11af72c9db10b78"),
        ("psycopg", "3.3.10", "a0c6910e905c0bf28ece8a5c6374ecacdb21c32938dc376090add4b59b433440"),
        ("psycopg-c", "3.3.10", "6591572660e5e7d34bfc8eacad1886414feed3d11ba6e5fb9a6278e1ffc4ee3c"),
        ("psycopg-pool", "3.3.4", "be97c68ac0bf7c9eb95cd9640a5844e0eff3c5151df8805894d8873f30a8cecd"),
        ("pycparser", "3.12", "a076f3f489b39b43ed13563a1dafe42447445bec2e294154ec5c57fcdda4c85e"),
        ("pygments", "2.21.1", "25abec17e464ad42ce80606a0f2f9d9097c59868e168ec41f28620c1d74f15e6"),
        ("pyjwt", "2.15.1", "42d59d631f7768a1028a64c7ff581a9bf7519804daf91fc5b6c56e30eec5e193"),
        ("pymdown-extensions", "12.1", "4a254b771acfcddc6c110a7f4590d818f1f849e2d5aacf69b4b07c8dd2a9700d"),
        ("python3-openid", "3.2.0", "6626f771e0417486701e0b4daff762e7212e820ca5b29fcc0d05f6f8736dfa6b"),
        ("python-dateutil", "4.0.0", "a5e246f79eb80475e691bf93862cead98decd8a498cf53ba0516fcdc0f50dc1c"),
        ("pyyaml", "6.0.5", "7ff4001d34d9ff63ad938638843db68848258d6c7f5d3590b2fd95ace847002e"),
        ("pyyaml-env-tag", "1.1", "17109e1a528561e32f026364712fee1264bc2ea6715120891174ed1b980d2e04"),
        ("redis", "8.2.1", "950fa56fe0e16d12f82ab793875f7516dcb3d0d42151accbdfed5a8775c971b1"),
        ("referencing", "0.37.0", "381329a9f99628c9069361716891d34ad94af76e461dcb0335825aecc7692231"),
        ("requests", "2.34.2", "2a0d60c172f83ac6ab31e4554906c0f3b3588d37b5cb939b1c061f4907e278e0"),
        ("requests-oauthlib", "2.0.0", "7dd8a5c40426b779b0868c404bdef9768deccf22749cde15852df527e6269b36"),
        ("rich", "15.0.0", "33bd4ef74232fb73fe9279a257718407f169c09b78a87ad3d296f548e27de0bb"),
        ("rpds-py", "2026.12.2", "ab65e50ee17fdc6bffc64aaf4b5c904b1f0b022f9f823fdfe01929f8e6c2752c"),
        ("rq", "2.12.0", "97e349a00e9f2a18962102b3dca156cb5ce315d3ef38145e24ba9cabd16a9361"),
        ("setuptools", "84.1.0", "5231689c6ac8156cd155cfb98c3fd6fb252c3e7e9bd3d78b64d3c55f132624c9"),
        ("social-auth-app-django", "6.1.0", "b192b1f7c432c7d5d552ac44f43d07c7c01bfd528c6dfa0f7605df5a8495afd8"),
        ("social-auth-core", "5.2.0", "e7b9990450291488deffce8d92d14d4396021b8d3c4a0ac5c32ec03bfaccc496"),
        ("sorl-thumbnail", "13.5.0", "e8965d2f64bd1ee363951641b0fa2b0dd3535de380561171f8fe03c9ccc24b6a"),
        ("sqlparse", "0.6.1", "3be5a72d04c873d690d7c6dedd33d6fae2ef82759881ceec02fc2efd0cba564f"),
        ("strawberry-graphql", "0.348.0", "87b174b1eb737b0f90cc72ffce8a51920cec4c10bd648bacc7260e2dc195bb4a"),
        ("strawberry-graphql-django", "0.99.4", "4570c81a5e69746195406aad6516bb89c27e81bb9d62f7b4a8a9310c4e1fac1f"),
        ("svgwrite", "1.4.3", "bb6b2b5450f1edbfa597d924f9ac2dd099e625562e492021d7dd614f65f8a22d"),
        ("tablib", "3.10.0", "5721bf3a52d491f8f843628a3a3200db164f6ad9e92fb6eaa64dc3f945f30ad9"),
        ("tomli", "2.5.0", "5d8bac3d603c97e6854424e5b2b5b741bdbde387e09f162fb0446812b4a8362b"),
        ("typing-extensions", "4.16.0", "481caa481374e813c1b176ada14e97f1f67a4539ce9cfeb3f350d78d6370c2e8"),
        ("tzdata", "2026.6", "0a10eec6e13ef16b627fabed9a5f2ba61a62b1c67f327305f4e7e412a70b4aec"),
        ("uritemplate", "4.2.0", "962201ba1c4edcab02e60f9a0d3821e82dfc5d2d6662a21abd533879bdb8a686"),
        ("urllib3", "2.8.1", "12e17a1ecf5a4b92c85b50e43c624b039033bf0ffadb98f77cd8e53fa57b0435"),
        ("watchdog", "7.1.1", "32b4c6b7fa0700782756b9faf868071c2a95249bbce48df5c3e0840b98fe8af5"),
        ("wheel", "0.48.0", "3217dcc807155e45db462d7ef2431f5ddda0d7273b700d05a67b271ceb1287ab"),
        ("zensical", "0.1.7", "332bfc6915940a806b80c23082b6fadcecdbadcfc7b08d8f3626b07121969877"),
        ("zensical-ui", "0.0.46", "fcd32f439e61b19e4afcfc18ddc93824923dc1a7ee55257c6e29d21b8c08294d"),
    )

    # The usage side: pynetbox, the API client library. Not installed on a host: in each consumer's venv
    # (bisos.cmdb's). Named here and in netboxUsage-sbom.pcs's readme.
    pynetboxVersion: str = "7.9.0"

    # Debian packages: Redis (NetBox needs 6.0+; Debian 13 has 8.0) and what psycopg-c is built with.
    aptPkgs: tuple = ("redis-server", "gcc", "libpq-dev", "python3.13-dev")

    confDir: pathlib.Path = pathlib.Path("/etc/netbox")
    # NETBOX_ROOT, the instance root of NetBox's wheel mode; also the account's home (banna).
    dataDir: pathlib.Path = pathlib.Path("/var/lib/netbox")

    # Read by systemd as root before the units drop to User=. root:acctName 640.
    envFile: pathlib.Path = pathlib.Path("/etc/default/netbox")
    rqEnvFile: pathlib.Path = pathlib.Path("/etc/default/netbox-rq")

    listenIp: str = "127.0.0.1"
    fqdn: str = bannaTcpPorts.hereFqdn('netbox')     # netbox.internal
    workers: int = 2
    threads: int = 3
    rqQueues: str = "high default low"

    # PostgreSQL (bisos.postgres's server): over its Unix socket, peer authentication as the account.
    dbName: str = "netbox"
    dbUser: str = "netbox"
    # Redis: Debian's redis-server, on loopback at its default port (not a BISOS-assigned port).
    redisHost: str = "127.0.0.1"
    redisPort: int = 6379

    # rawBisos convention: user admin, password the service's name.
    adminUser: str = "admin"
    adminPassword: str = "netbox"
    adminEmail: str = "admin@netbox.internal"
    # bisos.cmdb's own user, which its sync writes as (attributable; a superuser for now, rawBisos).
    cmdbUser: str = "cmdb"

    portNu: int = dataclasses.field(default_factory=lambda: _bannaPortNu('netbox'))

    def venvBin(self, name: str) -> pathlib.Path:
        return self.venv / "bin" / name

    @property
    def configFile(self) -> pathlib.Path:
        """configuration.py: generated, written only when absent. root:acctName 640."""
        return self.confDir / "configuration.py"

    @property
    def secretKeyFile(self) -> pathlib.Path:
        """Django's SECRET_KEY, generated once (never by the generator: it is not configuration)."""
        return self.confDir / "secret_key"

    @property
    def pepperFile(self) -> pathlib.Path:
        """API_TOKEN_PEPPERS[1], generated once: v2 API tokens need a pepper."""
        return self.confDir / "api_token_pepper"

    @property
    def cmdbTokenFile(self) -> pathlib.Path:
        """The cmdb user's v2 API token, as pynetbox takes it (nbt_<key>.<token>). Created once. root:acctName 640.

        Read by bisos.cmdb (with sudo); NetBox-instance specific, so on the platform that runs NetBox.
        """
        return self.confDir / "cmdb-api-token"

    @property
    def confLink(self) -> pathlib.Path:
        """NETBOX_ROOT/conf, where wheel mode loads configuration.py from: a link to confDir."""
        return self.dataDir / "conf"

    @property
    def staticDir(self) -> pathlib.Path:
        """Collected by netbox upgrade; served by nginx at /static/."""
        return self.dataDir / "static"

    @property
    def instanceDirs(self) -> tuple:
        """The writable directories of the instance root, owned by the account."""
        return tuple(self.dataDir / d for d in ("media", "scripts", "reports", "static"))

    @property
    def upgradedMarker(self) -> pathlib.Path:
        """Holds the version netbox upgrade last completed for; its run is skipped while it matches."""
        return self.dataDir / ".bisosUpgradedVersion"

    @property
    def listenAddr(self) -> str:
        return f"{self.listenIp}:{self.portNu}"

    @property
    def baseUrl(self) -> str:
        """The address humans browse and API clients use, through nginx."""
        return f"http://{self.fqdn}"

    @property
    def localUrl(self) -> str:
        """Straight to gunicorn, bypassing nginx."""
        return f"http://{self.listenAddr}"

    @property
    def apiUrl(self) -> str:
        return f"{self.baseUrl}/api/"

    @property
    def netboxCmnd(self) -> str:
        """The netbox CLI (Django's management commands), as the account, with the instance root."""
        return f"sudo -u {self.acctName} env NETBOX_ROOT={self.dataDir} {self.venvBin('netbox')}"


# A Singleton
netboxInfo = NetboxInfo()


def reqsContent(info: NetboxInfo = netboxInfo) -> str:
    """The hashed requirements file of NetBox's isolated venv."""
    return "".join(f"{n}=={v} --hash=sha256:{h}\n" for n, v, h in info.reqs)


def buildReqsContent(info: NetboxInfo = netboxInfo) -> str:
    """The hashed build requirements (psycopg-c's build backend), installed before the set."""
    return "".join(f"{n}=={v} --hash=sha256:{h}\n" for n, v, h in info.reqs if n in info.buildReqNames)


def isolatedVenvSetupScript(venv: pathlib.Path, python: str, reqs: str, arch: str, pipArgs: str = "") -> str:
    """Bash: an isolated venv, created once, then a hashed set installed into it. Idempotent.

    pip --require-hashes --no-deps: every file is checked against its pinned sha256, and nothing
    outside the set is pulled in. Satisfied pins are a no-op; a bumped set is applied. Refused on an
    architecture the hashes do not cover. (As bisos.devpi's, plus pipArgs: --no-build-isolation here.)
    """
    return f"""
set -e
a=$(dpkg --print-architecture)
[ "$a" = "{arch}" ] || {{ echo "{venv.name}: hashed set covers {arch} only, not $a" >&2; exit 1; }}
if [ ! -x {venv}/bin/pip ] ; then
    mkdir -p {venv.parent}
    {python} -m venv {venv}
fi
reqs=$(mktemp)
trap 'rm -f "$reqs"' EXIT
cat > "$reqs" <<'ISOLATED_REQS_EOF'
{reqs}ISOLATED_REQS_EOF
{venv}/bin/pip install --quiet --disable-pip-version-check --require-hashes --no-deps {pipArgs} -r "$reqs"
{venv}/bin/pip check
"""


def venvSetupScript(info: NetboxInfo = netboxInfo) -> str:
    """The build pins first, then the whole set, psycopg-c compiled against them (--no-build-isolation)."""
    return (isolatedVenvSetupScript(info.venv, info.venvPython, buildReqsContent(info), info.reqsArch)
            + isolatedVenvSetupScript(info.venv, info.venvPython, reqsContent(info), info.reqsArch,
                                      pipArgs="--no-build-isolation"))


def dbSetupScript(info: NetboxInfo = netboxInfo) -> str:
    """Bash: the role and the database, created if absent (as bisos.airflow's). Peer auth: no password."""
    return f"""
set -e
sudo -u postgres psql -tAc "SELECT 1 FROM pg_roles WHERE rolname='{info.dbUser}'" \\
    | grep -q 1 || sudo -u postgres psql -c "CREATE ROLE {info.dbUser} LOGIN"
sudo -u postgres psql -tAc "SELECT 1 FROM pg_database WHERE datname='{info.dbName}'" \\
    | grep -q 1 || sudo -u postgres createdb -O {info.dbUser} {info.dbName}
"""


def secretsScript(info: NetboxInfo = netboxInfo) -> str:
    """Bash: SECRET_KEY and the API token pepper, each generated once. root:acctName 640."""
    gen = (f"{info.venvPython} -c 'import secrets, string; "
           "c = string.ascii_letters + string.digits + \"!@#$%^&*(-_=+)\"; "
           "print(\"\".join(secrets.choice(c) for _ in range(60)))'")
    lines = ["set -e"]
    for f in (info.secretKeyFile, info.pepperFile):
        lines.append(f"if ! sudo test -s {f} ; then {gen} | sudo tee {f} >/dev/null ; fi")
        lines.append(f"sudo chown root:{info.acctName} {f}")
        lines.append(f"sudo chmod 640 {f}")
    return "\n".join(lines) + "\n"


def configFileContent(info: NetboxInfo = netboxInfo) -> str:
    """The content /etc/netbox/configuration.py is generated with. Written only when absent.

    Secrets are read from their files at start: the file itself is reproducible, so driftCheck can
    compare it. CENSUS_REPORTING_ENABLED and ISOLATED_DEPLOYMENT: no outbound calls.
    """
    return f"""\
# Generated by netbox-sbom.pcs from bisos.netbox.netboxInfo. Written only when absent;
# netboxAdmin.cs -i driftCheck compares it with its generator. Loaded by NetBox from
# NETBOX_ROOT/conf/configuration.py ({info.confLink} -> {info.confDir}).
import pathlib

ALLOWED_HOSTS = ["{info.fqdn}", "{info.listenIp}", "localhost"]
CSRF_TRUSTED_ORIGINS = ["{info.baseUrl}"]

# PostgreSQL over its Unix socket, peer authentication as the {info.acctName} account.
DATABASES = {{
    "default": {{
        "NAME": "{info.dbName}",
        "USER": "{info.dbUser}",
        "PASSWORD": "",
        "HOST": "",
        "PORT": "",
        "CONN_MAX_AGE": 300,
    }}
}}

REDIS = {{
    "tasks": {{"HOST": "{info.redisHost}", "PORT": {info.redisPort}, "DATABASE": 0, "SSL": False}},
    "caching": {{"HOST": "{info.redisHost}", "PORT": {info.redisPort}, "DATABASE": 1, "SSL": False}},
}}

SECRET_KEY = pathlib.Path("{info.secretKeyFile}").read_text().strip()
API_TOKEN_PEPPERS = {{1: pathlib.Path("{info.pepperFile}").read_text().strip()}}

TIME_ZONE = "UTC"

# No outbound calls: no census reporting, no fetching from the Internet.
CENSUS_REPORTING_ENABLED = False
ISOLATED_DEPLOYMENT = True
"""


def instanceRootScript(info: NetboxInfo = netboxInfo) -> str:
    """Bash: the instance root's directories (the account's) and conf -> confDir. Idempotent.

    dataDir is 751: nginx (www-data) must reach static/ (755) to serve /static/; media/ stays the account's.
    """
    dirs = " ".join(str(d) for d in info.instanceDirs)
    return f"""
set -e
sudo mkdir -p {info.dataDir} {dirs}
sudo chown {info.acctName}:{info.acctName} {info.dataDir} {dirs}
sudo chmod 751 {info.dataDir}
sudo chmod 755 {info.staticDir}
sudo chmod 750 {info.dataDir}/media {info.dataDir}/scripts {info.dataDir}/reports
sudo ln -sfn {info.confDir} {info.confLink}
"""


def upgradeScript(info: NetboxInfo = netboxInfo) -> str:
    """Bash: netbox upgrade (migrations, static files, search index), once per version. Idempotent.

    About 5 minutes on a first run (the migrations). Skipped while the marker holds this version.
    """
    return f"""
set -e
if [ "$(sudo cat {info.upgradedMarker} 2>/dev/null)" != "{info.netboxVersion}" ] ; then
    {info.netboxCmnd} upgrade --no-input
    echo "{info.netboxVersion}" | sudo -u {info.acctName} tee {info.upgradedMarker} >/dev/null
fi
"""


def superuserScript(info: NetboxInfo = netboxInfo) -> str:
    """Bash: the admin superuser, created if absent, with the rawBisos password. Idempotent."""
    probe = (f"from django.contrib.auth import get_user_model; import sys; "
             f"sys.exit(0 if get_user_model().objects.filter(username='{info.adminUser}').exists() else 1)")
    return f"""
set -e
if ! {info.netboxCmnd} shell -c "{probe}" ; then
    sudo -u {info.acctName} env NETBOX_ROOT={info.dataDir} DJANGO_SUPERUSER_PASSWORD={info.adminPassword} \\
        {info.venvBin('netbox')} createsuperuser --no-input --username {info.adminUser} --email {info.adminEmail}
fi
"""


_CMDB_TOKEN_SCRIPT = """\
from users.models import Token, User
u, _ = User.objects.get_or_create(username="@USER@")
u.is_superuser = True
u.is_active = True
u.save()
t = Token(user=u, description="bisos.cmdb sync (netbox-sbom.pcs)", write_enabled=True)
t.full_clean()
t.save()
print("nbt_" + t.key + "." + t.token)
"""


def cmdbTokenScript(info: NetboxInfo = netboxInfo) -> str:
    """Bash: the cmdb user and its v2 API token, created once; the token written to cmdbTokenFile. Idempotent.

    Skipped while the file holds a token. A new run (the file removed) makes a new token; older ones stay
    in NetBox until deleted there.
    """
    py = _CMDB_TOKEN_SCRIPT.replace("@USER@", info.cmdbUser)
    return f"""
set -e
if ! sudo test -s {info.cmdbTokenFile} ; then
    tok=$({info.netboxCmnd} shell -c '{py}' | tail -1)
    case "$tok" in nbt_*.*) ;; *) echo "netbox: no cmdb token made: $tok" >&2 ; exit 1 ;; esac
    echo "$tok" | sudo tee {info.cmdbTokenFile} >/dev/null
fi
sudo chown root:{info.acctName} {info.cmdbTokenFile}
sudo chmod 640 {info.cmdbTokenFile}
"""


def envFileContent(info: NetboxInfo = netboxInfo) -> str:
    """The content /etc/default/netbox (the gunicorn unit) is generated with. Written only when absent.

    ARGS is expanded by the unit's ExecStart as separate words ($ARGS). --no-control-socket: gunicorn 27
    otherwise opens a control socket in the home directory.
    """
    return (
        f"NETBOX_ROOT={info.dataDir}\n"
        f'ARGS="--bind {info.listenAddr} --workers {info.workers} --threads {info.threads}'
        f' --timeout 120 --max-requests 5000 --max-requests-jitter 500 --no-control-socket"\n'
    )


def rqEnvFileContent(info: NetboxInfo = netboxInfo) -> str:
    """The content /etc/default/netbox-rq (the rq worker unit) is generated with. Written only when absent."""
    return (
        f"NETBOX_ROOT={info.dataDir}\n"
        f'ARGS="{info.rqQueues}"\n'
    )


def sysdServiceLines(envFile: pathlib.Path, info: NetboxInfo = netboxInfo) -> str:
    """The identity lines every NetBox unit has in its [Service] section."""
    return (
        f"User={info.acctName}\n"
        f"Group={info.acctName}\n"
        f"EnvironmentFile={envFile}\n"
    )


def _kvMap(text: str) -> dict[str, str]:
    """KEY=VALUE lines of an EnvironmentFile; comments and blank lines are skipped."""
    pairs: dict[str, str] = {}
    for line in text.splitlines():
        line = line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, _, value = line.partition("=")
        pairs[key.strip()] = value.strip()
    return pairs


def kvDrift(liveText: str, generatedText: str) -> dict[str, list]:
    """Compare a live KEY=VALUE file with its generator: missing, differs, extra."""
    expected = _kvMap(generatedText)
    live = _kvMap(liveText)
    return {
        "missing": [k for k in expected if k not in live],
        "differs": [(k, expected[k], live[k]) for k in expected if k in live and live[k] != expected[k]],
        "extra": [k for k in live if k not in expected],
    }


def textDrift(liveText: str, generatedText: str) -> list[str]:
    """A unified diff of a structured file (configuration.py) against its generator; empty when they agree."""
    return list(difflib.unified_diff(generatedText.splitlines(), liveText.splitlines(),
                                     "generator", "live", lineterm=""))


def unitDrift(unitText: str, envFile: pathlib.Path, info: NetboxInfo = netboxInfo) -> list[str]:
    """The identity lines (sysdServiceLines) that an installed unit file lacks."""
    present = {line.strip() for line in unitText.splitlines()}
    return [line for line in sysdServiceLines(envFile, info).splitlines() if line not in present]


####+BEGIN: b:py3:cs:framework/endOfFile :basedOn "classification"
""" #+begin_org
* [[elisp:(org-cycle)][| *End-Of-Editable-Text* |]] :: emacs and org variables and control parameters
#+end_org """

#+STARTUP: showall

### local variables:
### no-byte-compile: t
### end:
####+END:
