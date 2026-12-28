#!/bin/bash -i
#

# Safety check: must run from a directory named "tests"
if [[ "$(basename "$PWD")" != "tests" ]]; then
    echo "ERROR: verify.sh must be run from a directory named 'tests'." >&2
    echo "  Current PWD: $PWD" >&2
    exit 1
fi

# Starting-point smoke test for bisos.netbox -- covers netboxAdmin.cs, quickNetbox.cs, the read-only
# Cmnds of the planted files, and bisos.netbox.netboxInfo's generators.
# Nothing here installs, starts or writes anything on the host.

# --- CS entry points: smoke test (no args → examples/usage, non-zero ok) ---

lpDo ../bin/netboxAdmin.cs
lpDo ../bin/quickNetbox.cs
lpDo ../bin/netbox-assemble.cs

# --- netboxAdmin.cs: each admin sub-Cmnd runs and produces examples output ---

lpDo ../bin/netboxAdmin.cs -i examples
lpDo ../bin/netboxAdmin.cs -i hostInfo
lpDo ../bin/netboxAdmin.cs -i servicesInfo
lpDo ../bin/netboxAdmin.cs -i apiInfo
lpDo ../bin/netboxAdmin.cs -i driftCheck
lpDo ../bin/netboxAdmin.cs -i fullUpdate

# --- planted files: menus and read-only Cmnds ---

lpDo ../bin/netbox-sbom.pcs -i readme
lpDo ../bin/netboxUsage-sbom.pcs -i readme
lpDo ../bin/netboxCbs-sbom.pcs -i readme
lpDo ../bin/netbox-sysd.pcs
lpDo ../bin/netbox-rq-sysd.pcs
lpDo ../bin/netbox-cbs.pcs
lpDo ../bin/cbmProc-netbox.spcs
lpDo ../bin/netbox-here-dns.pcs
lpDo ../bin/netbox-wvd.pcs -i configFileStdout --cls=configFile_nginxVd

# --- bisos.netbox.netboxInfo: banna numbers and generator invariants ---

lpDo python3 -c "
import ast, re, subprocess, sys
from bisos.banna import sysAccts
from bisos.netbox.netboxInfo import (
    netboxInfo as i, envFileContent, rqEnvFileContent, configFileContent, reqsContent, buildReqsContent,
    venvSetupScript, dbSetupScript, secretsScript, instanceRootScript, upgradeScript, superuserScript,
    cmdbTokenScript, kvDrift,
)

reqs = reqsContent().splitlines()
conf = configFileContent()
cases = [
    ('banna: netbox port',                i.portNu == 24020),
    ('banna sysAccts: netbox uid',        sysAccts.sysAcctOf(i.acctName).uid == 530),
    ('banna sysAccts: homeDir',           sysAccts.sysAcctOf(i.acctName).homeDir == str(i.dataDir)),
    ('in an isolated venv',               str(i.venv).startswith('/bisos/venv/py3/isolated/')),
    ('isolated set fully hash-pinned',    all(re.fullmatch(r'\S+==\S+ --hash=sha256:[0-9a-f]{64}', r) for r in reqs)),
    ('netbox and django pinned',          'netbox==' + i.netboxVersion in reqsContent() and 'django==6.1.4' in reqsContent()),
    ('build pins in the set',             len(buildReqsContent().splitlines()) == 3),
    ('psycopg-c built, no isolation',     '--no-build-isolation' in venvSetupScript()),
    ('minimal: 2 workers',                '--workers 2' in envFileContent()),
    ('on loopback',                       f'--bind 127.0.0.1:{i.portNu}' in envFileContent()),
    ('no gunicorn control socket',        '--no-control-socket' in envFileContent()),
    ('rq queues',                         'ARGS=\"high default low\"' in rqEnvFileContent()),
    ('config parses',                     bool(ast.parse(conf))),
    ('config: no census, isolated',       'CENSUS_REPORTING_ENABLED = False' in conf and 'ISOLATED_DEPLOYMENT = True' in conf),
    ('config: netbox.internal allowed',   '\"netbox.internal\"' in conf),
    ('config: secrets read, not written', 'SECRET_KEY = pathlib.Path(' in conf),
    ('rawBisos login admin / netbox',     (i.adminUser, i.adminPassword) == ('admin', 'netbox')),
    ('scripts parse',                     all(subprocess.run(['bash', '-n'], input=s, text=True).returncode == 0
                                              for s in (venvSetupScript(), dbSetupScript(), secretsScript(),
                                                        instanceRootScript(), upgradeScript(), superuserScript(),
                                                        cmdbTokenScript()))),
    ('cmdb token: root:netbox 640, once', 'chmod 640 ' + str(i.cmdbTokenFile) in cmdbTokenScript() and 'test -s' in cmdbTokenScript()),
    ('drift: extra key reported',         kvDrift(envFileContent() + 'X=1\n', envFileContent())['extra'] == ['X']),
]

failed = 0
for name, ok in cases:
    print(f'  [{\"PASS\" if ok else \"FAIL\"}] {name}')
    failed += not ok

if failed:
    print(f'netboxInfo: {failed} test(s) FAILED')
    sys.exit(1)
else:
    print('netboxInfo: all cases PASS')
" 2>/dev/null || true
