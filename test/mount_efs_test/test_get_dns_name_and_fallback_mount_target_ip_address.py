# Copyright 2017-2018 Amazon.com, Inc. and its affiliates. All Rights Reserved.
#
# Licensed under the MIT License. See the LICENSE accompanying this file
# for the specific language governing permissions and limitations under
# the License.

import socket
from unittest.mock import call

import pytest

import efs_utils_common
import efs_utils_common.context as context
import efs_utils_common.network_utils as network_utils
import mount_efs.dns_resolver as dns_resolver
from efs_utils_common.constants import (
    CONNECTION_MODE_AUTO,
    CONNECTION_MODE_ENDPOINT,
    CONNECTION_MODE_MOUNT_TARGET,
    ENDPOINTS_OUTSIDE_REGION_ERROR,
)

from .. import utils

try:
    import ConfigParser
except ImportError:
    from configparser import ConfigParser

FS_ID = "fs-deadbeef"
DEFAULT_REGION = "us-east-1"
DEFAULT_AZ = "us-east-1a"
DEFAULT_AZ_ID = "use1-az1"
DNS_NAME = "test.example.com"
IP_ADDRESS = "192.0.0.1"
SPECIAL_REGION_DNS_DICT = {
    "cn-north-1": "amazonaws.com.cn",
    "cn-northwest-1": "amazonaws.com.cn",
    "us-iso-east-1": "c2s.ic.gov",
    "us-iso-west-1": "c2s.ic.gov",
    "us-isob-east-1": "sc2s.sgov.gov",
    "us-isob-west-1": "sc2s.sgov.gov",
    "us-isof-south-1": "csp.hci.ic.gov",
    "us-isof-east-1": "csp.hci.ic.gov",
    "eu-isoe-west-1": "cloud.adc-e.uk",
}
SPECIAL_REGIONS = SPECIAL_REGION_DNS_DICT.keys()
DEFAULT_NFS_OPTIONS = {}
OPTIONS_WITH_AZ = {"az": DEFAULT_AZ}
OPTIONS_WITH_IP = {"mounttargetip": IP_ADDRESS}
OPTIONS_WITH_CROSSACCOUNT = {"crossaccount": None}
MOCK_EFS_AGENT = "fake-efs-client"
MOCK_EC2_AGENT = "fake-ec2-client"

TEST_SOCKET_GET_ADDR_INFO_RETURN = [
    (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", 80))
]


@pytest.fixture(autouse=True)
def setup(mocker):
    mocker.patch(
        "mount_efs.dns_resolver.get_target_region", return_value=DEFAULT_REGION
    )
    mocker.patch(
        "socket.getaddrinfo",
        return_value=TEST_SOCKET_GET_ADDR_INFO_RETURN,
    )
    context.MountContext().network_origin_inferred = None
    yield
    context.MountContext().network_origin_inferred = None


def _get_mock_config(
    dns_name_format="{az}.{fs_id}.efs.{region}.{dns_name_suffix}",
    dns_name_suffix="amazonaws.com",
    config_section="mount",
    has_fallback_to_mount_target_ip_address_item=True,
    fallback_to_mount_target_ip_address=False,
    connection_mode=CONNECTION_MODE_MOUNT_TARGET,
):
    try:
        config = ConfigParser.SafeConfigParser()
    except AttributeError:
        config = ConfigParser()
    config.add_section(efs_utils_common.constants.CONFIG_SECTION)
    if efs_utils_common.constants.CONFIG_SECTION != config_section:
        config.add_section(config_section)
    config.set(
        efs_utils_common.constants.CONFIG_SECTION, "dns_name_format", dns_name_format
    )
    config.set(config_section, "dns_name_suffix", dns_name_suffix)
    if has_fallback_to_mount_target_ip_address_item:
        config.set(
            efs_utils_common.constants.CONFIG_SECTION,
            efs_utils_common.constants.FALLBACK_TO_MOUNT_TARGET_IP_ADDRESS_ITEM,
            str(fallback_to_mount_target_ip_address),
        )
    config.set(
        efs_utils_common.constants.CONFIG_SECTION,
        efs_utils_common.constants.CONNECTION_MODE_ITEM,
        connection_mode,
    )

    return config


def test_get_dns_name_and_fallback_mount_target_ip_address():
    config = _get_mock_config()

    dns_name, ip_address = (
        dns_resolver.get_dns_name_and_fallback_mount_target_ip_address(
            config, FS_ID, DEFAULT_NFS_OPTIONS
        )
    )

    assert "%s.efs.%s.amazonaws.com" % (FS_ID, DEFAULT_REGION) == dns_name
    assert not ip_address


def test_get_dns_name_with_az_in_options():
    config = _get_mock_config("{az}.{fs_id}.efs.{region}.amazonaws.com")

    dns_name, ip_address = (
        dns_resolver.get_dns_name_and_fallback_mount_target_ip_address(
            config, FS_ID, OPTIONS_WITH_AZ
        )
    )

    assert (
        "%s.%s.efs.%s.amazonaws.com" % (DEFAULT_AZ, FS_ID, DEFAULT_REGION) == dns_name
    )
    assert None == ip_address


def test_get_dns_name_without_az_in_options():
    config = _get_mock_config("{az}.{fs_id}.efs.{region}.amazonaws.com")

    dns_name, ip_address = (
        dns_resolver.get_dns_name_and_fallback_mount_target_ip_address(
            config, FS_ID, DEFAULT_NFS_OPTIONS
        )
    )

    assert "%s.efs.%s.amazonaws.com" % (FS_ID, DEFAULT_REGION) == dns_name
    assert None == ip_address


def test_get_dns_name_with_ip_in_options(mocker):
    config = _get_mock_config()
    ip_address_connect_mock = mocker.patch(
        "mount_efs.dns_resolver.mount_target_ip_address_can_be_resolved",
        return_value=True,
    )
    dns_name, ip_address = (
        dns_resolver.get_dns_name_and_fallback_mount_target_ip_address(
            config, FS_ID, OPTIONS_WITH_IP
        )
    )

    assert "%s.efs.%s.amazonaws.com" % (FS_ID, DEFAULT_REGION) == dns_name
    assert IP_ADDRESS == ip_address
    utils.assert_called(ip_address_connect_mock)


def test_get_dns_name_with_crossaccount_in_options(mocker):
    config = _get_mock_config("{az}.{fs_id}.efs.{region}.amazonaws.com")

    get_az_id_mock = mocker.patch(
        "mount_efs.dns_resolver.get_az_id_from_instance_metadata",
        return_value=DEFAULT_AZ_ID,
    )

    dns_name, ip_address = (
        dns_resolver.get_dns_name_and_fallback_mount_target_ip_address(
            config, FS_ID, OPTIONS_WITH_CROSSACCOUNT
        )
    )

    assert (
        "%s.%s.efs.%s.amazonaws.com" % (DEFAULT_AZ_ID, FS_ID, DEFAULT_REGION)
        == dns_name
    )
    utils.assert_called(get_az_id_mock)


def test_get_dns_name_with_crossaccount_without_az_id(mocker, capsys):
    config = _get_mock_config()
    mocker.patch(
        "mount_efs.dns_resolver.get_az_id_from_instance_metadata",
        side_effect=RuntimeError("no metadata"),
    )

    with pytest.raises(SystemExit) as ex:
        dns_resolver.get_dns_name_and_fallback_mount_target_ip_address(
            config, FS_ID, OPTIONS_WITH_CROSSACCOUNT
        )

    assert 0 != ex.value.code
    out, err = capsys.readouterr()
    assert "crossaccount" in err


def test_mount_target_ip_with_crossaccount_is_rejected(mocker, capsys):
    config = _get_mock_config()
    mocker.patch(
        "mount_efs.dns_resolver.get_az_id_from_instance_metadata",
        return_value=DEFAULT_AZ_ID,
    )

    with pytest.raises(SystemExit) as ex:
        dns_resolver.get_dns_name_and_fallback_mount_target_ip_address(
            config, FS_ID, {"crossaccount": None, "mounttargetip": IP_ADDRESS}
        )

    assert 0 != ex.value.code
    out, err = capsys.readouterr()
    assert "incompatible" in err


def test_get_dns_name_suffix_hardcoded():
    config = _get_mock_config("{az}.{fs_id}.efs.{region}.amazonaws.com")

    dns_name, ip_address = (
        dns_resolver.get_dns_name_and_fallback_mount_target_ip_address(
            config, FS_ID, DEFAULT_NFS_OPTIONS
        )
    )

    assert "%s.efs.%s.amazonaws.com" % (FS_ID, DEFAULT_REGION) == dns_name
    assert None == ip_address


def test_get_dns_name_region_hardcoded(mocker):
    get_target_region_mock = mocker.patch("mount_efs.dns_resolver.get_target_region")

    config = _get_mock_config("{az}.{fs_id}.efs.%s.{dns_name_suffix}" % DEFAULT_REGION)

    dns_name, ip_address = (
        dns_resolver.get_dns_name_and_fallback_mount_target_ip_address(
            config, FS_ID, DEFAULT_NFS_OPTIONS
        )
    )

    # get_target_region will be called 1 time to get dns_name_suffix
    utils.assert_called_n_times(get_target_region_mock, 1)

    assert "%s.efs.%s.amazonaws.com" % (FS_ID, DEFAULT_REGION) == dns_name
    assert None == ip_address


def test_get_dns_name_region_and_suffix_hardcoded(mocker):
    get_target_region_mock = mocker.patch("mount_efs.dns_resolver.get_target_region")

    config = _get_mock_config("{az}.{fs_id}.efs.us-west-2.amazonaws.com")

    dns_name, ip_address = (
        dns_resolver.get_dns_name_and_fallback_mount_target_ip_address(
            config, FS_ID, DEFAULT_NFS_OPTIONS
        )
    )

    utils.assert_not_called(get_target_region_mock)

    assert "%s.efs.us-west-2.amazonaws.com" % FS_ID == dns_name
    assert None == ip_address


def test_get_dns_name_bad_format_wrong_specifiers():
    config = _get_mock_config("{foo}.efs.{bar}")

    with pytest.raises(ValueError) as ex:
        dns_resolver.get_dns_name_and_fallback_mount_target_ip_address(
            config, FS_ID, DEFAULT_NFS_OPTIONS
        )

    assert "must include" in str(ex.value)


def test_get_dns_name_bad_format_too_many_specifiers_1():
    config = _get_mock_config("{fs_id}.efs.{foo}")

    with pytest.raises(ValueError) as ex:
        dns_resolver.get_dns_name_and_fallback_mount_target_ip_address(
            config, FS_ID, DEFAULT_NFS_OPTIONS
        )

    assert "incorrect number" in str(ex.value)


def test_get_dns_name_bad_format_too_many_specifiers_2():
    config = _get_mock_config("{fs_id}.efs.{region}.{foo}")

    with pytest.raises(ValueError) as ex:
        dns_resolver.get_dns_name_and_fallback_mount_target_ip_address(
            config, FS_ID, DEFAULT_NFS_OPTIONS
        )

    assert "incorrect number" in str(ex.value)


def test_get_dns_name_unresolvable(mocker, capsys):
    config = _get_mock_config()

    mocker.patch("mount_efs.dns_resolver.get_target_region", return_value="us-east-1")
    mocker.patch(
        "efs_utils_common.network_utils.socket.getaddrinfo", side_effect=socket.gaierror
    )

    with pytest.raises(SystemExit) as ex:
        dns_resolver.get_dns_name_and_fallback_mount_target_ip_address(
            config, FS_ID, DEFAULT_NFS_OPTIONS
        )

    assert 0 != ex.value.code

    out, err = capsys.readouterr()
    assert "Failed to resolve" in err


def test_get_dns_name_special_region(mocker):
    for special_region in SPECIAL_REGIONS:
        mocker.patch(
            "mount_efs.dns_resolver.get_target_region", return_value=special_region
        )

        config_section = "mount.%s" % special_region
        special_dns_name_suffix = SPECIAL_REGION_DNS_DICT[special_region]

        config = _get_mock_config(
            dns_name_suffix=special_dns_name_suffix, config_section=config_section
        )

        (
            dns_name,
            ip_address,
        ) = dns_resolver.get_dns_name_and_fallback_mount_target_ip_address(
            config, FS_ID, DEFAULT_NFS_OPTIONS
        )

        assert (
            "%s.efs.%s.%s" % (FS_ID, special_region, special_dns_name_suffix)
            == dns_name
        )
        assert ip_address == None


def test_get_dns_name_region_in_suffix(mocker):
    get_target_region_mock = mocker.patch("mount_efs.dns_resolver.get_target_region")

    for special_region in SPECIAL_REGIONS:
        special_dns_name_suffix = SPECIAL_REGION_DNS_DICT[special_region]
        dns_name_suffix = "%s.%s" % (special_region, special_dns_name_suffix)

        config = _get_mock_config(
            "{fs_id}.efs.{dns_name_suffix}", dns_name_suffix=dns_name_suffix
        )

        (
            dns_name,
            ip_address,
        ) = dns_resolver.get_dns_name_and_fallback_mount_target_ip_address(
            config, FS_ID, DEFAULT_NFS_OPTIONS
        )

        assert (
            "%s.efs.%s.%s" % (FS_ID, special_region, special_dns_name_suffix)
            == dns_name
        )
        assert None == ip_address

    # get_target_region will be called 1 time for each region to get dns_name_suffix
    utils.assert_called_n_times(get_target_region_mock, len(SPECIAL_REGIONS))


def test_dns_name_can_be_resolved_dns_resolve_failure(mocker):
    dns_mock = mocker.patch("socket.getaddrinfo", side_effect=socket.gaierror)
    resolved, dns_error = network_utils.dns_name_can_be_resolved(DNS_NAME)
    assert not resolved
    utils.assert_called(dns_mock)


def test_dns_name_can_be_resolved_dns_resolve_succeed():
    resolved, dns_error = network_utils.dns_name_can_be_resolved(DNS_NAME)
    assert resolved is True
    assert dns_error is None


def test_dns_name_can_be_resolved_nxdomain(mocker):
    nxdomain_error = socket.gaierror(socket.EAI_NONAME, "Name or service not known")
    mocker.patch("socket.getaddrinfo", side_effect=nxdomain_error)
    resolved, dns_error = network_utils.dns_name_can_be_resolved(DNS_NAME)
    assert resolved is False
    assert dns_error == socket.EAI_NONAME


def test_dns_name_can_be_resolved_temporary_failure(mocker):
    temp_error = socket.gaierror(
        socket.EAI_AGAIN, "Temporary failure in name resolution"
    )
    mocker.patch("socket.getaddrinfo", side_effect=temp_error)
    resolved, dns_error = network_utils.dns_name_can_be_resolved(DNS_NAME)
    assert resolved is False
    assert dns_error == socket.EAI_AGAIN


def test_dns_name_can_be_resolved_fqdn_retry_succeeds(mocker):
    """First DNS attempt fails, FQDN retry with dot succeeds."""
    nxdomain_error = socket.gaierror(socket.EAI_NONAME, "Name or service not known")
    mocker.patch(
        "socket.getaddrinfo",
        side_effect=[
            nxdomain_error,
            [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("10.0.1.47", 0))],
        ],
    )
    resolved, dns_error = network_utils.dns_name_can_be_resolved(DNS_NAME)
    assert resolved is True
    assert dns_error is None


def test_dns_name_can_be_resolved_fqdn_retry_different_error(mocker):
    """First attempt fails with EAI_AGAIN, FQDN retry fails with EAI_NONAME.
    We return the retry error (more accurate after bypassing search domain)."""
    first_error = socket.gaierror(socket.EAI_AGAIN, "Temporary failure")
    retry_error = socket.gaierror(socket.EAI_NONAME, "Name or service not known")
    mocker.patch("socket.getaddrinfo", side_effect=[first_error, retry_error])
    resolved, dns_error = network_utils.dns_name_can_be_resolved(DNS_NAME)
    assert resolved is False
    assert dns_error == socket.EAI_NONAME


def test_dns_name_can_be_resolved_fqdn_retry_both_timeout(mocker):
    """Both attempts fail with EAI_AGAIN — not NXDOMAIN."""
    temp_error = socket.gaierror(socket.EAI_AGAIN, "Temporary failure")
    mocker.patch("socket.getaddrinfo", side_effect=[temp_error, temp_error])
    resolved, dns_error = network_utils.dns_name_can_be_resolved(DNS_NAME)
    assert resolved is False
    assert dns_error == socket.EAI_AGAIN


def test_dns_name_can_be_resolved_literal_attempted_first_no_retry(mocker):
    """When the literal name resolves, resolution is attempted exactly once, as-is,
    and no trailing-dot retry is performed.

    Regression guard: the literal name MUST be the first (and, on success, only)
    resolution attempt. If the attempt order is reversed to try the dotted name
    first, the recorded call arg will be the dotted name and this test fails.
    """
    dns_mock = mocker.patch(
        "socket.getaddrinfo", return_value=TEST_SOCKET_GET_ADDR_INFO_RETURN
    )

    resolved, dns_error = network_utils.dns_name_can_be_resolved(DNS_NAME)

    assert resolved is True
    assert dns_error is None
    assert dns_mock.call_count == 1
    assert dns_mock.call_args_list[0] == call(DNS_NAME, None, socket.AF_UNSPEC)


def test_dns_name_can_be_resolved_attempts_literal_before_dotted(mocker):
    """When only the trailing-dot (FQDN) form resolves, the function must attempt
    the literal name FIRST and then retry with the trailing dot, in that order.

    Regression guard: this is the exact ordering that broke. Only the dotted form
    resolves here, so if the attempt order is reversed the function would succeed on
    its first (dotted) attempt and never touch the literal form, making call_count 1
    instead of 2 and failing this test.
    """

    def fake_getaddrinfo(host, *args, **kwargs):
        # Only the trailing-dot form resolves; the literal form raises NXDOMAIN.
        if host == DNS_NAME + ".":
            return TEST_SOCKET_GET_ADDR_INFO_RETURN
        raise socket.gaierror

    dns_mock = mocker.patch("socket.getaddrinfo", side_effect=fake_getaddrinfo)

    resolved, dns_error = network_utils.dns_name_can_be_resolved(DNS_NAME)

    assert resolved is True
    assert dns_error is None
    # Exactly two attempts, in order: literal first, then trailing-dot retry.
    assert dns_mock.call_count == 2
    assert dns_mock.call_args_list == [
        call(DNS_NAME, None, socket.AF_UNSPEC),
        call(DNS_NAME + ".", None, socket.AF_UNSPEC),
    ]
    # And the has_calls form (ordered) as an explicit ordering guard.
    dns_mock.assert_has_calls(
        [
            call(DNS_NAME, None, socket.AF_UNSPEC),
            call(DNS_NAME + ".", None, socket.AF_UNSPEC),
        ]
    )


def test_dns_name_can_be_resolved_already_dotted_input_no_retry(mocker):
    """An input that is already an absolute FQDN (trailing dot) is attempted once,
    exactly as given, and is never retried with an extra dot appended.
    """
    dotted_name = DNS_NAME + "."
    dns_mock = mocker.patch("socket.getaddrinfo", side_effect=socket.gaierror)

    resolved, dns_error = network_utils.dns_name_can_be_resolved(dotted_name)

    assert resolved is False
    assert dns_error is None
    assert dns_mock.call_count == 1
    assert dns_mock.call_args_list[0] == call(dotted_name, None, socket.AF_UNSPEC)


def test_get_dns_name_and_fall_back_ip_address_success(mocker):
    """
    When the dns name cannot be resolved, and the fallback to mount target ip address is retrieved
    """
    config = _get_mock_config()

    dns_mock = mocker.patch("socket.getaddrinfo", side_effect=socket.gaierror)
    get_fallback_mount_target_ip_mock = mocker.patch(
        "mount_efs.dns_resolver.get_fallback_mount_target_ip_address",
        return_value=IP_ADDRESS,
    )

    dns_name, ip_address = (
        dns_resolver.get_dns_name_and_fallback_mount_target_ip_address(
            config, FS_ID, DEFAULT_NFS_OPTIONS
        )
    )

    assert "%s.efs.%s.amazonaws.com" % (FS_ID, DEFAULT_REGION) == dns_name
    assert IP_ADDRESS == ip_address

    utils.assert_called(dns_mock)
    utils.assert_called(get_fallback_mount_target_ip_mock)


def test_get_dns_name_and_mount_target_ip_address_via_option_success(mocker):
    """
    When the mount target ip address is passed through mount options and can be connected
    """
    config = _get_mock_config()

    dns_mock = mocker.patch("socket.getaddrinfo")
    get_fallback_mount_target_ip_mock = mocker.patch(
        "mount_efs.dns_resolver.get_fallback_mount_target_ip_address"
    )
    ip_address_connect_mock = mocker.patch(
        "mount_efs.dns_resolver.mount_target_ip_address_can_be_resolved",
        return_value=True,
    )

    dns_name, ip_address = (
        dns_resolver.get_dns_name_and_fallback_mount_target_ip_address(
            config, FS_ID, OPTIONS_WITH_IP
        )
    )

    assert "%s.efs.%s.amazonaws.com" % (FS_ID, DEFAULT_REGION) == dns_name
    assert IP_ADDRESS == ip_address

    utils.assert_not_called(dns_mock)
    utils.assert_not_called(get_fallback_mount_target_ip_mock)
    utils.assert_called(ip_address_connect_mock)


def test_get_dns_name_and_mount_target_ip_address_via_option_failure(mocker, capsys):
    """
    When the mount target ip address is passed through mount options and cannot be connected
    """
    config = _get_mock_config()

    dns_mock = mocker.patch("socket.getaddrinfo")
    get_fallback_mount_target_ip_mock = mocker.patch(
        "mount_efs.dns_resolver.get_fallback_mount_target_ip_address"
    )
    ip_address_connect_mock = mocker.patch(
        "mount_efs.dns_resolver.mount_target_ip_address_can_be_resolved",
        side_effect=efs_utils_common.exceptions.FallbackException("Timeout"),
    )

    with pytest.raises(SystemExit) as ex:
        dns_resolver.get_dns_name_and_fallback_mount_target_ip_address(
            config, FS_ID, OPTIONS_WITH_IP
        )

        assert 0 != ex.value.code

        out, err = capsys.readouterr()
        assert "Failed to resolve" not in err
        assert IP_ADDRESS in err
        assert "Cannot connect" in err
        assert "Timeout" in err

    utils.assert_not_called(dns_mock)
    utils.assert_not_called(get_fallback_mount_target_ip_mock)
    utils.assert_called(ip_address_connect_mock)


def test_get_dns_name_and_fall_back_ip_address_failure(mocker, capsys):
    """
    When the dns name cannot be resolved, and the fallback to mount target ip address throw FallbackException
    """
    config = _get_mock_config()

    dns_mock = mocker.patch("socket.getaddrinfo", side_effect=socket.gaierror)
    get_fallback_mount_target_ip_mock = mocker.patch(
        "mount_efs.dns_resolver.get_fallback_mount_target_ip_address",
        side_effect=efs_utils_common.exceptions.FallbackException("timeout"),
    )

    with pytest.raises(SystemExit) as ex:
        dns_resolver.get_dns_name_and_fallback_mount_target_ip_address(
            config, FS_ID, DEFAULT_NFS_OPTIONS
        )

        assert 0 != ex.value.code

        out, err = capsys.readouterr()
        assert "cannot be retrieved" in err

    utils.assert_called(dns_mock)
    utils.assert_called(get_fallback_mount_target_ip_mock)


def test_get_dns_name_with_ipv6_in_options(mocker):
    config = _get_mock_config()
    ipv6_address = "2001:0db8:85a3:0000:0000:8a2e:0370:7334"
    options_with_ipv6 = {"mounttargetip": ipv6_address}
    ip_address_connect_mock = mocker.patch(
        "mount_efs.dns_resolver.mount_target_ip_address_can_be_resolved",
        return_value=True,
    )
    dns_name, ip_address = (
        dns_resolver.get_dns_name_and_fallback_mount_target_ip_address(
            config, FS_ID, options_with_ipv6
        )
    )

    assert "%s.efs.%s.amazonaws.com" % (FS_ID, DEFAULT_REGION) == dns_name
    assert ipv6_address == ip_address
    utils.assert_called(ip_address_connect_mock)


def _mock_client_metadata(
    mocker,
    az_id=DEFAULT_AZ_ID,
    client_region=DEFAULT_REGION,
    configured_region=DEFAULT_REGION,
):
    """Mock what the client learns about itself from instance metadata."""
    mocker.patch(
        "efs_utils_common.metadata.request_instance_az_id",
        return_value=az_id,
    )
    mocker.patch(
        "efs_utils_common.metadata.get_instance_client_region",
        return_value=client_region,
    )
    mocker.patch(
        "efs_utils_common.metadata.get_configured_region",
        return_value=configured_region,
    )


def test_endpoint_fallback_path(mocker):
    config = _get_mock_config(connection_mode=CONNECTION_MODE_AUTO)
    options_for_endpoint = {"tls": None, "iam": None}

    dns_mock = mocker.patch(
        "socket.getaddrinfo",
        side_effect=socket.gaierror(socket.EAI_NONAME, "Name or service not known"),
    )
    get_fallback_mount_target_ip_mock = mocker.patch(
        "mount_efs.dns_resolver.get_fallback_mount_target_ip_address",
        side_effect=efs_utils_common.exceptions.FallbackException("timeout"),
    )

    _mock_client_metadata(mocker)

    dns_name, ip_address = (
        dns_resolver.get_dns_name_and_fallback_mount_target_ip_address(
            config, FS_ID, options_for_endpoint
        )
    )

    assert "%s.efs.%s.amazonaws.com" % (FS_ID, DEFAULT_REGION) == dns_name
    assert ip_address is None
    assert options_for_endpoint["endpoint_mode"] == "endpoint"
    assert options_for_endpoint["client_az"] == DEFAULT_AZ_ID
    assert context.MountContext().network_origin_inferred == "AWS_NETWORK"

    utils.assert_called(dns_mock)
    utils.assert_called(get_fallback_mount_target_ip_mock)


def _mount_with_endpoint(mocker, config, options):
    mocker.patch(
        "socket.getaddrinfo",
        side_effect=socket.gaierror(socket.EAI_NONAME, "Name or service not known"),
    )
    mocker.patch(
        "mount_efs.dns_resolver.get_fallback_mount_target_ip_address",
        side_effect=efs_utils_common.exceptions.FallbackException("timeout"),
    )
    return dns_resolver.get_dns_name_and_fallback_mount_target_ip_address(
        config, FS_ID, options
    )


def _assert_endpoint_fails_outside_region(mocker, capsys, config, options):
    with pytest.raises(SystemExit) as ex:
        _mount_with_endpoint(mocker, config, options)

    assert 0 != ex.value.code
    _, err = capsys.readouterr()
    assert ENDPOINTS_OUTSIDE_REGION_ERROR in err
    assert "client_az" not in options


def test_endpoint_without_imds_fails_outside_region(mocker, capsys):
    """Without instance metadata or a configured AZ ID, the client is outside AWS."""
    config = _get_mock_config(connection_mode=CONNECTION_MODE_AUTO)
    options = {"tls": None, "iam": None}
    _mock_client_metadata(mocker, az_id=None, client_region=None)

    _assert_endpoint_fails_outside_region(mocker, capsys, config, options)


def test_connection_mode_endpoint_without_imds_fails_outside_region(mocker, capsys):
    config = _get_mock_config(connection_mode=CONNECTION_MODE_ENDPOINT)
    options = {"tls": None, "iam": None}
    _mock_client_metadata(mocker, az_id=None, client_region=None)

    _assert_endpoint_fails_outside_region(mocker, capsys, config, options)


def test_endpoint_from_another_region_fails(mocker, capsys):
    """Endpoints are only supported from inside the file system's region."""
    config = _get_mock_config(connection_mode=CONNECTION_MODE_AUTO)
    options = {"tls": None, "iam": None}
    _mock_client_metadata(mocker, client_region="us-west-2")

    _assert_endpoint_fails_outside_region(mocker, capsys, config, options)


def test_mount_target_dns_without_imds_is_unchanged(mocker):
    """The region check applies to endpoints only, not to mount targets."""
    config = _get_mock_config(connection_mode=CONNECTION_MODE_AUTO)
    options = {"tls": None, "iam": None}
    az_id_mock = mocker.patch(
        "efs_utils_common.metadata.request_instance_az_id", return_value=None
    )

    dns_name, ip_address = (
        dns_resolver.get_dns_name_and_fallback_mount_target_ip_address(
            config, FS_ID, options
        )
    )

    assert "%s.efs.%s.amazonaws.com" % (FS_ID, DEFAULT_REGION) == dns_name
    assert ip_address is None
    assert "endpoint_mode" not in options
    utils.assert_not_called(az_id_mock)


def test_mount_target_ip_fallback_without_imds_is_unchanged(mocker):
    config = _get_mock_config(connection_mode=CONNECTION_MODE_AUTO)
    options = {"tls": None, "iam": None}
    mocker.patch(
        "socket.getaddrinfo",
        side_effect=socket.gaierror(socket.EAI_NONAME, "Name or service not known"),
    )
    mocker.patch(
        "mount_efs.dns_resolver.get_fallback_mount_target_ip_address",
        return_value=IP_ADDRESS,
    )
    az_id_mock = mocker.patch(
        "efs_utils_common.metadata.request_instance_az_id", return_value=None
    )

    _, ip_address = dns_resolver.get_dns_name_and_fallback_mount_target_ip_address(
        config, FS_ID, options
    )

    assert IP_ADDRESS == ip_address
    assert "endpoint_mode" not in options
    utils.assert_not_called(az_id_mock)


def test_endpoint_azid_option_overrides_configured_az_id(mocker):
    """The azid mount option names the client's AZ, like the az_id config item."""
    config = _get_config_with_az_id("use1-az4")
    options = {"tls": None, "iam": None, "azid": "use1-az6"}
    _mock_client_metadata(mocker)

    _mount_with_endpoint(mocker, config, options)

    assert options["client_az"] == "use1-az6"
    assert context.MountContext().network_origin_inferred == "AWS_NETWORK"


def test_endpoint_azid_option_from_another_region_fails(mocker, capsys):
    config = _get_mock_config(connection_mode=CONNECTION_MODE_AUTO)
    options = {"tls": None, "iam": None, "azid": "usw2-az1"}
    _mock_client_metadata(mocker, client_region="us-west-2")

    _assert_endpoint_fails_outside_region(mocker, capsys, config, options)


def test_endpoint_without_instance_metadata_leaves_az_id_to_create_mount_session(
    mocker,
):
    """
    Without instance metadata, a declared AZ ID from another region is sent on:
    CreateMountSession rejects it, and efs-proxy fails the mount.
    """
    config = _get_config_with_az_id("usw2-az1")
    config.set(efs_utils_common.constants.CONFIG_SECTION, "region", "us-west-2")
    options = {"tls": None, "iam": None}
    # The file system is in us-east-1, for example from a file system ARN.
    _mock_client_metadata(
        mocker, az_id=None, client_region=None, configured_region="us-east-1"
    )

    _mount_with_endpoint(mocker, config, options)

    assert options["client_az"] == "usw2-az1"


def test_endpoint_without_instance_metadata_keeps_az_id_in_config_region(
    mocker,
):
    config = _get_config_with_az_id("usw2-az1")
    config.set(efs_utils_common.constants.CONFIG_SECTION, "region", "us-west-2")
    options = {"tls": None, "iam": None}
    _mock_client_metadata(
        mocker, az_id=None, client_region=None, configured_region="us-west-2"
    )

    _mount_with_endpoint(mocker, config, options)

    assert options["client_az"] == "usw2-az1"


def test_endpoint_prefers_instance_metadata_region_over_config_region(mocker):
    """The region config item is the file system's region where metadata is known."""
    config = _get_mock_config(connection_mode=CONNECTION_MODE_AUTO)
    config.set(efs_utils_common.constants.CONFIG_SECTION, "region", "us-west-2")
    options = {"tls": None, "iam": None}
    _mock_client_metadata(
        mocker, client_region="us-east-1", configured_region="us-east-1"
    )

    _mount_with_endpoint(mocker, config, options)

    assert options["client_az"] == DEFAULT_AZ_ID


def test_endpoint_without_instance_metadata_uses_az_id_in_file_system_region(mocker):
    """A declared AZ ID in the file system's region places the client there."""
    config = _get_config_with_az_id("use1-az4")
    options = {"tls": None, "iam": None}
    _mock_client_metadata(mocker, az_id=None, client_region=None)

    _mount_with_endpoint(mocker, config, options)

    assert options["client_az"] == "use1-az4"


def test_endpoint_azid_option_with_environment_region_without_instance_metadata(
    mocker,
):
    """E.g. a container with AWS_REGION set: the region names the file system's region."""
    config = _get_mock_config(connection_mode=CONNECTION_MODE_AUTO)
    options = {"tls": None, "iam": None, "azid": "usw2-az1"}
    _mock_client_metadata(
        mocker, az_id=None, client_region=None, configured_region="us-west-2"
    )

    _mount_with_endpoint(mocker, config, options)

    assert options["client_az"] == "usw2-az1"


def test_endpoint_fails_without_a_file_system_region(mocker, capsys):
    config = _get_config_with_az_id("use1-az4")
    options = {"tls": None, "iam": None}
    _mock_client_metadata(
        mocker, az_id=None, client_region=None, configured_region=None
    )

    _assert_endpoint_fails_outside_region(mocker, capsys, config, options)


def test_endpoint_sends_declared_az_id_when_instance_region_matches(mocker):
    """Instance metadata and the file system agree; the declared AZ ID is not checked."""
    config = _get_mock_config(connection_mode=CONNECTION_MODE_AUTO)
    options = {"tls": None, "iam": None, "azid": "usw2-az1"}
    _mock_client_metadata(mocker)

    _mount_with_endpoint(mocker, config, options)

    assert options["client_az"] == "usw2-az1"


def test_endpoint_keeps_client_az_when_no_region_is_configured(mocker):
    """Without a configured region the mount targets the client's own region."""
    config = _get_mock_config(connection_mode=CONNECTION_MODE_AUTO)
    options = {"tls": None, "iam": None}
    _mock_client_metadata(mocker, configured_region=None)

    _mount_with_endpoint(mocker, config, options)

    assert options["client_az"] == DEFAULT_AZ_ID


def _get_config_with_az_id(az_id):
    config = _get_mock_config(connection_mode=CONNECTION_MODE_AUTO)
    config.set(efs_utils_common.constants.CONFIG_SECTION, "az_id", az_id)
    return config


def test_endpoint_configured_az_id_overrides_instance_metadata(mocker):
    config = _get_config_with_az_id("use1-az4")
    options = {"tls": None, "iam": None}
    _mock_client_metadata(mocker)

    _mount_with_endpoint(mocker, config, options)

    assert options["client_az"] == "use1-az4"
    assert context.MountContext().network_origin_inferred == "AWS_NETWORK"


def test_endpoint_configured_az_id_without_instance_metadata(mocker):
    """Hosts without instance metadata can name their AZ and region in the config."""
    config = _get_config_with_az_id("use1-az4")
    config.set(efs_utils_common.constants.CONFIG_SECTION, "region", DEFAULT_REGION)
    options = {"tls": None, "iam": None}
    _mock_client_metadata(mocker, az_id=None, client_region=None)

    _mount_with_endpoint(mocker, config, options)

    assert options["client_az"] == "use1-az4"
    assert context.MountContext().network_origin_inferred == "AWS_NETWORK"


def test_endpoint_configured_az_id_from_another_region_fails(mocker, capsys):
    """The configured AZ ID describes the client, so the region check still applies."""
    config = _get_config_with_az_id("usw2-az1")
    options = {"tls": None, "iam": None}
    _mock_client_metadata(mocker, client_region="us-west-2")

    _assert_endpoint_fails_outside_region(mocker, capsys, config, options)


def test_endpoint_empty_configured_az_id_uses_instance_metadata(mocker):
    config = _get_config_with_az_id("")
    options = {"tls": None, "iam": None}
    _mock_client_metadata(mocker)

    _mount_with_endpoint(mocker, config, options)

    assert options["client_az"] == DEFAULT_AZ_ID


def _get_fargate_config(az_id=None, region=None):
    config = _get_mock_config(connection_mode=CONNECTION_MODE_AUTO)
    config.add_section(efs_utils_common.constants.CLIENT_INFO_SECTION)
    config.set(
        efs_utils_common.constants.CLIENT_INFO_SECTION,
        "source",
        efs_utils_common.constants.ECS_FARGATE_CLIENT_IDENTIFIER,
    )
    if az_id is not None:
        config.set(efs_utils_common.constants.CONFIG_SECTION, "az_id", az_id)
    if region is not None:
        config.set(efs_utils_common.constants.CONFIG_SECTION, "region", region)
    return config


def _mock_fargate_metadata(mocker, configured_region=DEFAULT_REGION):
    """Mock the instance metadata lookups a Fargate client must not make."""
    mocker.patch(
        "efs_utils_common.metadata.get_configured_region",
        return_value=configured_region,
    )
    return (
        mocker.patch("efs_utils_common.metadata.request_instance_az_id"),
        mocker.patch("efs_utils_common.metadata.get_region_from_instance_metadata"),
    )


def test_endpoint_fargate_without_az_id_fails_outside_region(mocker, capsys):
    """
    Fargate has no EC2 instance metadata to ask, so without az_id there is no AZ ID
    to show the task runs in the file system's region.
    """
    config = _get_fargate_config(region=DEFAULT_REGION)
    options = {"tls": None, "iam": None}
    az_id_mock, region_mock = _mock_fargate_metadata(mocker)

    _assert_endpoint_fails_outside_region(mocker, capsys, config, options)

    utils.assert_not_called(az_id_mock)
    utils.assert_not_called(region_mock)


def test_endpoint_fargate_configured_az_id_uses_config_region(mocker):
    config = _get_fargate_config(az_id="usw2-az1", region="us-west-2")
    options = {"tls": None, "iam": None}
    az_id_mock, region_mock = _mock_fargate_metadata(
        mocker, configured_region="us-west-2"
    )

    _mount_with_endpoint(mocker, config, options)

    assert options["client_az"] == "usw2-az1"
    assert context.MountContext().network_origin_inferred == "AWS_NETWORK"
    utils.assert_not_called(az_id_mock)
    utils.assert_not_called(region_mock)


def test_endpoint_fargate_leaves_az_id_from_another_region_to_create_mount_session(
    mocker,
):
    config = _get_fargate_config(az_id="usw2-az1", region="us-west-2")
    options = {"tls": None, "iam": None}
    _, region_mock = _mock_fargate_metadata(mocker, configured_region="us-east-1")

    _mount_with_endpoint(mocker, config, options)

    assert options["client_az"] == "usw2-az1"
    utils.assert_not_called(region_mock)


def test_endpoint_fargate_azid_option_overrides_configured_az_id(mocker):
    config = _get_fargate_config(az_id="use1-az4", region=DEFAULT_REGION)
    options = {"tls": None, "iam": None, "azid": "use1-az6"}
    az_id_mock, _ = _mock_fargate_metadata(mocker)

    _mount_with_endpoint(mocker, config, options)

    assert options["client_az"] == "use1-az6"
    utils.assert_not_called(az_id_mock)


def test_connection_mode_endpoint_skips_dns_resolution(mocker):
    config = _get_mock_config(connection_mode=CONNECTION_MODE_ENDPOINT)
    options = {"tls": None, "iam": None}
    _mock_client_metadata(mocker)
    dns_mock = mocker.patch("socket.getaddrinfo")

    dns_name, ip_address = (
        dns_resolver.get_dns_name_and_fallback_mount_target_ip_address(
            config, FS_ID, options
        )
    )

    assert "%s.efs.%s.amazonaws.com" % (FS_ID, DEFAULT_REGION) == dns_name
    assert ip_address is None
    assert options["endpoint_mode"] == CONNECTION_MODE_ENDPOINT
    assert not dns_mock.called


def test_connection_mode_endpoint_requires_tls_and_iam(mocker, capsys):
    config = _get_mock_config(connection_mode=CONNECTION_MODE_ENDPOINT)

    with pytest.raises(SystemExit) as ex:
        dns_resolver.get_dns_name_and_fallback_mount_target_ip_address(
            config, FS_ID, {}
        )

    assert 0 != ex.value.code
    out, err = capsys.readouterr()
    assert "tls" in err and "iam" in err


def test_connection_mode_mount_target_never_uses_endpoint(mocker, capsys):
    config = _get_mock_config(connection_mode=CONNECTION_MODE_MOUNT_TARGET)
    options = {"tls": None, "iam": None}
    _mock_client_metadata(mocker)

    with pytest.raises(SystemExit) as ex:
        _mount_with_endpoint(mocker, config, options)

    assert 0 != ex.value.code
    assert "endpoint_mode" not in options

    out, err = capsys.readouterr()
    assert "Failed to resolve" in err


def test_endpoint_not_triggered_on_non_nxdomain(mocker, capsys):
    """When DNS fails with a non-NXDOMAIN error (e.g. timeout), an endpoint
    should NOT be triggered."""
    config = _get_mock_config(connection_mode=CONNECTION_MODE_AUTO)
    options = {"tls": None, "iam": None}

    mocker.patch(
        "socket.getaddrinfo",
        side_effect=socket.gaierror(
            socket.EAI_AGAIN, "Temporary failure in name resolution"
        ),
    )
    mocker.patch(
        "mount_efs.dns_resolver.get_fallback_mount_target_ip_address",
        side_effect=efs_utils_common.exceptions.FallbackException("timeout"),
    )

    with pytest.raises(SystemExit) as ex:
        dns_resolver.get_dns_name_and_fallback_mount_target_ip_address(
            config, FS_ID, options
        )

    assert 0 != ex.value.code
    assert "endpoint_mode" not in options

    out, err = capsys.readouterr()
    assert "Failed to resolve" in err


MT_IP_ADDRESS = "10.61.1.120"


def _mount_with_mount_target(mocker, config, options, reachable):
    """DNS returns NXDOMAIN and DescribeMountTargets returns a mount target.

    Only the helper lookup and the port 2049 probe are stubbed, so the real
    get_fallback_mount_target_ip_address runs.
    """
    mocker.patch(
        "socket.getaddrinfo",
        side_effect=socket.gaierror(socket.EAI_NONAME, "Name or service not known"),
    )
    mocker.patch(
        "mount_efs.dns_resolver.check_if_fall_back_to_mount_target_ip_address_is_enabled",
        return_value=True,
    )
    lookup_mock = mocker.patch(
        "mount_efs.dns_resolver.get_fallback_mount_target_ip_address_helper",
        return_value=MT_IP_ADDRESS,
    )
    probe_mock = mocker.patch(
        "mount_efs.dns_resolver.mount_target_ip_address_can_be_resolved",
        return_value=True,
        side_effect=(
            None
            if reachable
            else efs_utils_common.exceptions.FallbackException(
                "Connection to the mount target IP address %s timeout." % MT_IP_ADDRESS
            )
        ),
    )
    return lookup_mock, probe_mock


def test_unreachable_mount_target_uses_endpoint(mocker):
    """A mount target in another VPC that this client cannot reach is treated
    like no mount target: the mount uses an endpoint."""
    config = _get_mock_config(connection_mode=CONNECTION_MODE_AUTO)
    options = {"tls": None, "iam": None}
    lookup_mock, probe_mock = _mount_with_mount_target(
        mocker, config, options, reachable=False
    )
    _mock_client_metadata(mocker)

    dns_name, ip_address = (
        dns_resolver.get_dns_name_and_fallback_mount_target_ip_address(
            config, FS_ID, options
        )
    )

    assert ip_address is None
    assert options["endpoint_mode"] == CONNECTION_MODE_ENDPOINT
    assert options["client_az"] == DEFAULT_AZ_ID
    utils.assert_called(lookup_mock)
    utils.assert_called(probe_mock)


def test_reachable_mount_target_found_by_lookup_is_still_used(mocker):
    """A mount target reached over VPC peering or Transit Gateway keeps being
    used, even when an endpoint is available."""
    config = _get_mock_config(connection_mode=CONNECTION_MODE_AUTO)
    options = {"tls": None, "iam": None}
    _mount_with_mount_target(mocker, config, options, reachable=True)

    dns_name, ip_address = (
        dns_resolver.get_dns_name_and_fallback_mount_target_ip_address(
            config, FS_ID, options
        )
    )

    assert ip_address == MT_IP_ADDRESS
    assert "endpoint_mode" not in options


@pytest.mark.parametrize(
    "connection_mode, options",
    [
        (CONNECTION_MODE_MOUNT_TARGET, {"tls": None, "iam": None}),
        (CONNECTION_MODE_AUTO, {"tls": None}),
        (CONNECTION_MODE_AUTO, {}),
    ],
)
def test_unreachable_mount_target_without_endpoint_reports_connect_failure(
    mocker, capsys, connection_mode, options
):
    """When the mount cannot use an endpoint, an unreachable mount target
    fails with the same connect error as before."""
    config = _get_mock_config(connection_mode=connection_mode)
    _mount_with_mount_target(mocker, config, options, reachable=False)

    with pytest.raises(SystemExit) as ex:
        dns_resolver.get_dns_name_and_fallback_mount_target_ip_address(
            config, FS_ID, options
        )

    assert 0 != ex.value.code
    assert "endpoint_mode" not in options
    out, err = capsys.readouterr()
    assert "Failed to resolve" in err
    assert (
        "Cannot connect to file system mount target ip address %s" % MT_IP_ADDRESS
        in err
    )
    assert "timeout" in err


def test_unreachable_mount_target_on_non_nxdomain_reports_connect_failure(
    mocker, capsys
):
    """A DNS error other than NXDOMAIN never selects an endpoint."""
    config = _get_mock_config(connection_mode=CONNECTION_MODE_AUTO)
    options = {"tls": None, "iam": None}
    _mount_with_mount_target(mocker, config, options, reachable=False)
    mocker.patch(
        "socket.getaddrinfo",
        side_effect=socket.gaierror(
            socket.EAI_AGAIN, "Temporary failure in name resolution"
        ),
    )

    with pytest.raises(SystemExit):
        dns_resolver.get_dns_name_and_fallback_mount_target_ip_address(
            config, FS_ID, options
        )

    assert "endpoint_mode" not in options
    out, err = capsys.readouterr()
    assert "Cannot connect to file system mount target ip address" in err


def _fail_to_get_target_region(mocker, capsys, connection_mode):
    config = _get_mock_config(connection_mode=connection_mode)
    mocker.patch("efs_utils_common.metadata.get_configured_region", return_value=None)
    mocker.patch(
        "efs_utils_common.metadata.get_region_from_instance_metadata",
        side_effect=Exception("no instance metadata"),
    )
    mocker.patch(
        "efs_utils_common.metadata.get_region_from_legacy_dns_format",
        side_effect=Exception("no region in dns_name_format"),
    )
    with pytest.raises(SystemExit) as ex:
        efs_utils_common.metadata.get_target_region(config, {})
    assert 0 != ex.value.code
    return capsys.readouterr()[1]


def test_missing_region_in_auto_mode_also_says_endpoints_need_the_region(
    mocker, capsys
):
    """Without a region the path is not chosen yet, so the error covers both."""
    err = _fail_to_get_target_region(mocker, capsys, CONNECTION_MODE_AUTO)

    assert "Error retrieving region" in err
    assert ENDPOINTS_OUTSIDE_REGION_ERROR in err


def test_missing_region_in_mount_target_mode_is_unchanged(mocker, capsys):
    err = _fail_to_get_target_region(mocker, capsys, CONNECTION_MODE_MOUNT_TARGET)

    assert "Error retrieving region" in err
    assert ENDPOINTS_OUTSIDE_REGION_ERROR not in err


def test_missing_region_in_endpoint_mode_also_says_how_to_set_the_region(
    mocker, capsys
):
    """E.g. an in-region container that cannot reach instance metadata."""
    err = _fail_to_get_target_region(mocker, capsys, CONNECTION_MODE_ENDPOINT)

    assert "Error retrieving region" in err
    assert ENDPOINTS_OUTSIDE_REGION_ERROR in err
