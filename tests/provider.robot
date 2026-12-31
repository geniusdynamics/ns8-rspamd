*** Settings ***
Library         SSHLibrary
Suite Teardown  Close All Connections

*** Test Cases ***
Private scanner lifecycle on NS8
    ${dir} =    Execute Command    mktemp -d /var/tmp/rspamd-ci.XXXXXXXX
    Put File    ${CURDIR}/vm-lifecycle.sh    ${dir}/lifecycle.sh
    Put File    ${CURDIR}/fixtures/clean.eml    ${dir}/clean.eml
    ${stdout}    ${stderr}    ${rc} =    Execute Command
    ...    bash '${dir}/lifecycle.sh' '${IMAGE_URL}' '${dir}'
    ...    return_stdout=True    return_stderr=True    return_rc=True    timeout=12 minutes
    Log    ${stdout}
    Log    ${stderr}
    Should Be Equal As Integers    ${rc}    0    ${stdout}\n${stderr}
    Should Contain    ${stdout}    Scanner lifecycle passed

# Lifecycle helper performs add-module, configure-module, real HTTPS scans,
# rotation, clone-module, backup, restore-module and remove-module.
