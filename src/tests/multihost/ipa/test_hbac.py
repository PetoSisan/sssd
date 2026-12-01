""" IPA hbac test cases

:requirement: HBAC (ipa_provider)
:casecomponent: sssd
:subsystemteam: sst_idm_sssd
:upstream: yes
:status: approved
"""
import pytest
import time
import re
from sssd.testlib.ipa.utils import ipaTools
from sssd.testlib.common.utils import sssdTools
from sssd.testlib.common.expect import pexpect_ssh


@pytest.mark.usefixtures('default_ipa_users',
                         'disable_allow_all_hbac',
                         'reset_password')
@pytest.mark.tier2
@pytest.mark.hbac
class Testipahbac(object):

    def test_hbac_refresh_time(self, multihost):
        """
        :title: hbac: Verify cached hbac rule is applied
         for the refresh time period
        :id: c839fd33-65da-4252-82cf-5ba88ad02f55
        """
        ipa_server = ipaTools(multihost.master[0])
        ipa_client = ipaTools(multihost.client[0])
        sssd_client = sssdTools(multihost.client[0])
        domain_name = '%s/%s' % ('domain',
                                 sssd_client.get_domain_section_name())
        client_host = multihost.client[0].sys_hostname
        pexpect_ssh(client_host, 'foobar1', 'Secret123', debug=False)
        ipa_server.add_hbac_rule('test1', 'foobar1', client_host, 'sshd')
        multihost.client[0].service_sssd('stop')
        sssd_client.remove_sss_cache('/var/lib/sss/db')
        hbac_params = {'ipa_hbac_refresh': '60'}
        sssd_client.sssd_conf(domain_name, hbac_params)
        multihost.client[0].service_sssd('start')
        login_status = ipa_client.ssh_login('foobar1', 'Secret123',
                                            client_host, command='id')
        if login_status:
            status = 'PASS'
        # update the rule
        update_rule = "ipa hbacrule-remove-user --users='foobar1' test1"
        # sleep for 20 seconds
        time.sleep(20)
        multihost.master[0].run_command(update_rule)
        login_status = ipa_client.ssh_login('foobar1', 'Secret123',
                                            client_host, command='id')
        if login_status:
            status = 'PASS'
        time.sleep(45)
        # now it should not allow login
        login_status = ipa_client.ssh_login('foobar1', 'Secret123',
                                            client_host)
        if not login_status:
            status = 'PASS'
        sssd_client.sssd_conf(domain_name, hbac_params, action='delete')
        multihost.client[0].service_sssd('restart')
        ipa_server.del_hbac_rule('test1')
        assert status == 'PASS'
