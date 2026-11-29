# Copyright 2017-2018 Amazon.com, Inc. and its affiliates. All Rights Reserved.
#
# Licensed under the MIT License. See the LICENSE accompanying this file
# for the specific language governing permissions and limitations under
# the License.
import socket

import pytest

import efs_utils_common
import efs_utils_common.context as context
import mount_efs
import mount_efs.dns_resolver as dns_resolver
import mount_s3files
import mount_s3files.dns_resolver as s3files_dns_resolver

from .. import utils

try:
    import ConfigParser
except ImportError:
    from configparser import ConfigParser

DEFAULT_AZ = "us-east-1a"
CORRECT_DEVICE_DESCRIPTORS_FS_ID = [
    ("fs-deadbeef", ("fs-deadbeef", "/", None)),
    ("fs-deadbeef:/", ("fs-deadbeef", "/", None)),
    ("fs-deadbeef:/some/subpath", ("fs-deadbeef", "/some/subpath", None)),
    (
        "fs-deadbeef:/some/subpath/with:colons",
        ("fs-deadbeef", "/some/subpath/with:colons", None),
    ),
]
CORRECT_DEVICE_DESCRIPTORS_CNAME_DNS = [
    ("custom-cname.example.com", ("fs-deadbeef", "/", None)),
    ("custom-cname.example.com:/", ("fs-deadbeef", "/", None)),
    ("custom-cname.example.com:/some/subpath", ("fs-deadbeef", "/some/subpath", None)),
    (
        "custom-cname.example.com:/some/subpath/with:colons",
        ("fs-deadbeef", "/some/subpath/with:colons", None),
    ),
]
CORRECT_DEVICE_DESCRIPTORS_CNAME_DNS_WITH_AZ = [
    ("custom-cname.example.com", ("fs-deadbeef", "/", DEFAULT_AZ)),
    ("custom-cname.example.com:/", ("fs-deadbeef", "/", DEFAULT_AZ)),
    (
        "custom-cname.example.com:/some/subpath",
        ("fs-deadbeef", "/some/subpath", DEFAULT_AZ),
    ),
    (
        "custom-cname.example.com:/some/subpath/with:colons",
        ("fs-deadbeef", "/some/subpath/with:colons", DEFAULT_AZ),
    ),
]
DEFAULT_REGION = "us-east-1"
DEFAULT_NFS_OPTIONS = {}
FS_ID = "fs-deadbeef"
OPTIONS_WITH_AZ = {"az": DEFAULT_AZ}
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
    mount_context = context.MountContext()
    mount_context.reset()
    mount_context.fqdn_regex_pattern = mount_efs.FQDN_REGEX_PATTERN
    mount_context.service = efs_utils_common.constants.EFS_SERVICE_NAME
    yield mount_context
    mount_context.reset()


def _get_mock_config(
    dns_name_format="{az}.{fs_id}.efs.{region}.{dns_name_suffix}",
    dns_name_suffix="amazonaws.com",
    cloudwatch_enabled="false",
    has_fallback_to_mount_target_ip_address_item=True,
    fallback_to_mount_target_ip_address=False,
):
    try:
        config = ConfigParser.SafeConfigParser()
    except AttributeError:
        config = ConfigParser()
    config.add_section(efs_utils_common.constants.CONFIG_SECTION)
    config.add_section(efs_utils_common.constants.CLOUDWATCH_LOG_SECTION)
    config.set(
        efs_utils_common.constants.CONFIG_SECTION, "dns_name_format", dns_name_format
    )
    config.set(
        efs_utils_common.constants.CONFIG_SECTION, "dns_name_suffix", dns_name_suffix
    )
    config.set(
        efs_utils_common.constants.CLOUDWATCH_LOG_SECTION, "enabled", cloudwatch_enabled
    )
    if has_fallback_to_mount_target_ip_address_item:
        config.set(
            efs_utils_common.constants.CONFIG_SECTION,
            efs_utils_common.constants.FALLBACK_TO_MOUNT_TARGET_IP_ADDRESS_ITEM,
            str(fallback_to_mount_target_ip_address),
        )

    # These tests exercise the legacy DNS path, so keep them off endpoints
    config.set(
        efs_utils_common.constants.CONFIG_SECTION,
        efs_utils_common.constants.CONNECTION_MODE_ITEM,
        efs_utils_common.constants.CONNECTION_MODE_MOUNT_TARGET,
    )

    return config


def test_match_device_correct_descriptors_fs_id(mocker):
    config = _get_mock_config()
    for device, (fs_id, path, az) in CORRECT_DEVICE_DESCRIPTORS_FS_ID:
        assert (fs_id, path, az) == dns_resolver.match_device(
            config, device, DEFAULT_NFS_OPTIONS
        )


def _mock_getaddrinfo_return(canonname, family=socket.AF_INET, ip="93.184.216.34"):
    """Helper to build a mock getaddrinfo return value with AI_CANONNAME."""
    sockaddr = (ip, 0) if family == socket.AF_INET else (ip, 0, 0, 0)
    return [(family, socket.SOCK_STREAM, 6, canonname, sockaddr)]


def test_match_device_correct_descriptors_cname_dns_suffix_override_region(mocker):
    get_dns_name_mock = mocker.patch(
        "mount_efs.dns_resolver.get_dns_name",
        return_value="fs-deadbeef.efs.cn-north-1.amazonaws.com.cn",
    )
    getaddrinfo_mock = mocker.patch(
        "socket.getaddrinfo",
        return_value=_mock_getaddrinfo_return(
            "fs-deadbeef.efs.cn-north-1.amazonaws.com.cn"
        ),
    )
    config = _get_mock_config()
    for device, (fs_id, path, az) in CORRECT_DEVICE_DESCRIPTORS_CNAME_DNS:
        assert (fs_id, path, az) == dns_resolver.match_device(
            config, device, DEFAULT_NFS_OPTIONS
        )
    utils.assert_called(get_dns_name_mock)
    utils.assert_called(getaddrinfo_mock)


def test_match_device_correct_descriptors_cname_dns_adc_suffix(mocker):
    """ADC regions use DNS suffixes with hyphens (e.g. cloud.adc-e.uk)"""
    adc_dns_name = "fs-deadbeef.efs.eu-isoe-west-1.cloud.adc-e.uk"
    get_dns_name_mock = mocker.patch(
        "mount_efs.dns_resolver.get_dns_name",
        return_value=adc_dns_name,
    )
    getaddrinfo_mock = mocker.patch(
        "socket.getaddrinfo",
        return_value=_mock_getaddrinfo_return(adc_dns_name),
    )
    config = _get_mock_config(dns_name_suffix="cloud.adc-e.uk")
    for device, (fs_id, path, az) in CORRECT_DEVICE_DESCRIPTORS_CNAME_DNS:
        assert (fs_id, path, az) == dns_resolver.match_device(
            config, device, DEFAULT_NFS_OPTIONS
        )
    utils.assert_called(get_dns_name_mock)
    utils.assert_called(getaddrinfo_mock)
    utils.assert_called(get_dns_name_mock)
    utils.assert_called(getaddrinfo_mock)


def test_match_device_correct_descriptors_cname_dns_primary(mocker):
    get_dns_name_mock = mocker.patch(
        "mount_efs.dns_resolver.get_dns_name",
        return_value="fs-deadbeef.efs.us-east-1.amazonaws.com",
    )
    getaddrinfo_mock = mocker.patch(
        "socket.getaddrinfo",
        return_value=_mock_getaddrinfo_return(
            "fs-deadbeef.efs.us-east-1.amazonaws.com"
        ),
    )
    config = _get_mock_config()
    for device, (fs_id, path, az) in CORRECT_DEVICE_DESCRIPTORS_CNAME_DNS:
        assert (fs_id, path, az) == dns_resolver.match_device(
            config, device, DEFAULT_NFS_OPTIONS
        )
    utils.assert_called(get_dns_name_mock)
    utils.assert_called(getaddrinfo_mock)


def test_match_device_correct_descriptors_cname_dns_secondary(mocker):
    get_dns_name_mock = mocker.patch(
        "mount_efs.dns_resolver.get_dns_name",
        return_value="fs-deadbeef.efs.us-east-1.amazonaws.com",
    )
    getaddrinfo_mock = mocker.patch(
        "socket.getaddrinfo",
        return_value=_mock_getaddrinfo_return(
            "fs-deadbeef.efs.us-east-1.amazonaws.com"
        ),
    )
    config = _get_mock_config()
    for device, (fs_id, path, az) in CORRECT_DEVICE_DESCRIPTORS_CNAME_DNS:
        assert (fs_id, path, az) == dns_resolver.match_device(
            config, device, DEFAULT_NFS_OPTIONS
        )
    utils.assert_called(get_dns_name_mock)
    utils.assert_called(getaddrinfo_mock)


def test_match_device_correct_descriptors_cname_dns_tertiary(mocker):
    get_dns_name_mock = mocker.patch(
        "mount_efs.dns_resolver.get_dns_name",
        return_value="fs-deadbeef.efs.us-east-1.amazonaws.com",
    )
    getaddrinfo_mock = mocker.patch(
        "socket.getaddrinfo",
        return_value=_mock_getaddrinfo_return(
            "fs-deadbeef.efs.us-east-1.amazonaws.com"
        ),
    )
    config = _get_mock_config()
    for device, (fs_id, path, az) in CORRECT_DEVICE_DESCRIPTORS_CNAME_DNS:
        assert (fs_id, path, az) == dns_resolver.match_device(
            config, device, DEFAULT_NFS_OPTIONS
        )
    utils.assert_called(get_dns_name_mock)
    utils.assert_called(getaddrinfo_mock)


def test_match_device_correct_descriptors_cname_dns_amongst_invalid(mocker):
    get_dns_name_mock = mocker.patch(
        "mount_efs.dns_resolver.get_dns_name",
        return_value="fs-deadbeef.efs.us-east-1.amazonaws.com",
    )
    getaddrinfo_mock = mocker.patch(
        "socket.getaddrinfo",
        return_value=_mock_getaddrinfo_return(
            "fs-deadbeef.efs.us-east-1.amazonaws.com"
        ),
    )
    config = _get_mock_config()
    for device, (fs_id, path, az) in CORRECT_DEVICE_DESCRIPTORS_CNAME_DNS:
        assert (fs_id, path, az) == dns_resolver.match_device(
            config, device, DEFAULT_NFS_OPTIONS
        )
    utils.assert_called(get_dns_name_mock)
    utils.assert_called(getaddrinfo_mock)


def test_match_device_unresolvable_domain(mocker, capsys):
    mocker.patch("socket.getaddrinfo", side_effect=socket.gaierror)
    config = _get_mock_config()
    with pytest.raises(SystemExit) as ex:
        dns_resolver.match_device(
            config, "custom-cname.example.com", DEFAULT_NFS_OPTIONS
        )

    assert 0 != ex.value.code
    out, err = capsys.readouterr()
    assert "Failed to resolve" in err


def test_match_device_no_hostnames(mocker, capsys):
    getaddrinfo_mock = mocker.patch(
        "socket.getaddrinfo",
        return_value=_mock_getaddrinfo_return(""),
    )
    config = _get_mock_config()
    with pytest.raises(SystemExit) as ex:
        dns_resolver.match_device(
            config, "custom-cname.example.com", DEFAULT_NFS_OPTIONS
        )

    assert 0 != ex.value.code
    out, err = capsys.readouterr()
    assert "did not resolve" in err
    utils.assert_called(getaddrinfo_mock)


def test_match_device_no_hostnames2(mocker, capsys):
    getaddrinfo_mock = mocker.patch(
        "socket.getaddrinfo",
        return_value=[
            (socket.AF_INET6, socket.SOCK_STREAM, 6, "", ("::1", 0, 0, 0)),
            (socket.AF_INET6, socket.SOCK_STREAM, 6, "", ("::2", 0, 0, 0)),
        ],
    )
    config = _get_mock_config()
    with pytest.raises(SystemExit) as ex:
        dns_resolver.match_device(
            config, "custom-cname.example.com", DEFAULT_NFS_OPTIONS
        )

    assert 0 != ex.value.code
    out, err = capsys.readouterr()
    assert "did not resolve" in err
    utils.assert_called(getaddrinfo_mock)


def test_match_device_resolve_to_invalid_efs_dns_name(mocker, capsys):
    getaddrinfo_mock = mocker.patch(
        "socket.getaddrinfo",
        return_value=_mock_getaddrinfo_return("invalid-efs-name.example.com"),
    )
    config = _get_mock_config()
    with pytest.raises(SystemExit) as ex:
        dns_resolver.match_device(
            config, "custom-cname.example.com", DEFAULT_NFS_OPTIONS
        )

    assert 0 != ex.value.code
    out, err = capsys.readouterr()
    assert "did not resolve to a valid DNS name" in err
    utils.assert_called(getaddrinfo_mock)


def test_match_device_resolve_to_unexpected_efs_dns_name(mocker, capsys):
    get_dns_name_mock = mocker.patch(
        "mount_efs.dns_resolver.get_dns_name",
        return_value="fs-deadbeef.efs.us-west-1.amazonaws.com",
    )
    getaddrinfo_mock = mocker.patch(
        "socket.getaddrinfo",
        return_value=_mock_getaddrinfo_return(
            "fs-deadbeef.efs.us-east-1.amazonaws.com"
        ),
    )
    config = _get_mock_config()
    with pytest.raises(SystemExit) as ex:
        dns_resolver.match_device(
            config, "custom-cname.example.com", DEFAULT_NFS_OPTIONS
        )

    assert 0 != ex.value.code
    out, err = capsys.readouterr()
    assert "did not resolve to a valid DNS name" in err
    utils.assert_called(get_dns_name_mock)
    utils.assert_called(getaddrinfo_mock)


def test_match_device_fqdn_same_as_dns_name(mocker, capsys):
    dns_name = "%s.efs.us-east-1.amazonaws.com" % FS_ID
    getaddrinfo_mock = mocker.patch(
        "socket.getaddrinfo",
        return_value=_mock_getaddrinfo_return(dns_name),
    )
    efs_fqdn_match = mount_efs.FQDN_REGEX_PATTERN.match(dns_name)
    assert efs_fqdn_match
    assert FS_ID == efs_fqdn_match.group("fs_id")

    config = _get_mock_config()
    expected_dns_name = dns_resolver.get_dns_name(config, FS_ID, DEFAULT_NFS_OPTIONS)
    assert dns_name == expected_dns_name

    for device, (fs_id, path, az) in CORRECT_DEVICE_DESCRIPTORS_CNAME_DNS:
        assert (fs_id, path, az) == dns_resolver.match_device(
            config, device, DEFAULT_NFS_OPTIONS
        )
    utils.assert_called(getaddrinfo_mock)


def test_match_device_fqdn_same_as_dns_name_with_az(mocker, capsys):
    dns_name = "%s.%s.efs.us-east-1.amazonaws.com" % (DEFAULT_AZ, FS_ID)
    getaddrinfo_mock = mocker.patch(
        "socket.getaddrinfo",
        return_value=_mock_getaddrinfo_return(dns_name),
    )
    efs_fqdn_match = mount_efs.FQDN_REGEX_PATTERN.match(dns_name)
    assert efs_fqdn_match
    assert FS_ID == efs_fqdn_match.group("fs_id")

    config = _get_mock_config()
    expected_dns_name = dns_resolver.get_dns_name(config, FS_ID, OPTIONS_WITH_AZ)
    assert dns_name == expected_dns_name
    for device, (fs_id, path, az) in CORRECT_DEVICE_DESCRIPTORS_CNAME_DNS_WITH_AZ:
        assert (fs_id, path, az) == dns_resolver.match_device(
            config, device, OPTIONS_WITH_AZ
        )
    utils.assert_called(getaddrinfo_mock)


def test_match_device_with_az_dns_name_mount_az_not_in_option(mocker):
    # When dns_name is provided for mounting, if the az is not provided in the mount option, also dns_name contains az
    # info, verify that the az info returned is equal to the az info in the dns name
    dns_name = "us-east-1a.fs-deadbeef.efs.us-east-1.amazonaws.com"
    config = _get_mock_config()
    get_dns_name_mock = mocker.patch(
        "mount_efs.dns_resolver.get_dns_name",
        return_value=dns_name,
    )
    getaddrinfo_mock = mocker.patch(
        "socket.getaddrinfo",
        return_value=_mock_getaddrinfo_return(dns_name),
    )
    fsid, path, az = dns_resolver.match_device(config, dns_name, DEFAULT_NFS_OPTIONS)

    assert az == "us-east-1a"

    utils.assert_called(get_dns_name_mock)
    utils.assert_called(getaddrinfo_mock)


def test_match_device_with_az_dns_name_mount_az_in_option(mocker):
    # When dns_name is provided for mounting, if the az is provided in the mount option, also dns_name contains az
    # info, verify that the az info returned is equal to the az info in the dns name
    dns_name = "us-east-1a.fs-deadbeef.efs.us-east-1.amazonaws.com"
    config = _get_mock_config()
    get_dns_name_mock = mocker.patch(
        "mount_efs.dns_resolver.get_dns_name",
        return_value=dns_name,
    )
    getaddrinfo_mock = mocker.patch(
        "socket.getaddrinfo",
        return_value=_mock_getaddrinfo_return(dns_name),
    )
    fsid, path, az = dns_resolver.match_device(config, dns_name, OPTIONS_WITH_AZ)

    assert az == "us-east-1a"

    utils.assert_called(get_dns_name_mock)
    utils.assert_called(getaddrinfo_mock)


def test_match_device_with_dns_name_mount_az_in_option(mocker):
    # When dns_name is mapping to the az_dns_name, and the az field is provided to the option, verify that the az info returned is
    # equal to the az info in the dns name
    dns_name = "example.random.com"
    az_dns_name = "us-east-1a.fs-deadbeef.efs.us-east-1.amazonaws.com"
    config = _get_mock_config()
    get_dns_name_mock = mocker.patch(
        "mount_efs.dns_resolver.get_dns_name",
        return_value=az_dns_name,
    )
    getaddrinfo_mock = mocker.patch(
        "socket.getaddrinfo",
        return_value=_mock_getaddrinfo_return(az_dns_name),
    )
    fsid, path, az = dns_resolver.match_device(config, dns_name, OPTIONS_WITH_AZ)

    assert az == "us-east-1a"

    utils.assert_called(get_dns_name_mock)
    utils.assert_called(getaddrinfo_mock)


def test_match_device_with_dns_name_mount_az_in_option_not_match(mocker, capsys):
    # When dns_name is mapping to the az_dns_name, and the az field is provided to the option, while the two az value is not
    # the same, verify that exception is thrown
    dns_name = "example.random.com"
    az_dns_name = "us-east-1b.fs-deadbeef.efs.us-east-1.amazonaws.com"
    config = _get_mock_config()
    get_dns_name_mock = mocker.patch(
        "mount_efs.dns_resolver.get_dns_name",
        return_value=az_dns_name,
    )
    getaddrinfo_mock = mocker.patch(
        "socket.getaddrinfo",
        return_value=_mock_getaddrinfo_return(az_dns_name),
    )

    with pytest.raises(SystemExit) as ex:
        dns_resolver.match_device(config, dns_name, OPTIONS_WITH_AZ)

    assert 0 != ex.value.code
    out, err = capsys.readouterr()
    assert "does not match the az provided" in err
    utils.assert_not_called(get_dns_name_mock)
    utils.assert_called(getaddrinfo_mock)


def test_match_device_ipv6_only_mount_target_resolves_via_fqdn(mocker):
    """When an FQDN resolves to an IPv6-only mount target, match_device should
    succeed using getaddrinfo (AF_INET6) instead of failing like gethostbyname_ex would.
    """
    dns_name = "fs-deadbeef.efs.us-east-1.amazonaws.com"
    ipv6_addr = "2600:1f16:1090:8802:228c:6404:76f8:e3c5"
    config = _get_mock_config()
    get_dns_name_mock = mocker.patch(
        "mount_efs.dns_resolver.get_dns_name",
        return_value=dns_name,
    )
    getaddrinfo_mock = mocker.patch(
        "socket.getaddrinfo",
        return_value=_mock_getaddrinfo_return(
            dns_name, family=socket.AF_INET6, ip=ipv6_addr
        ),
    )

    for device, (
        expected_fs_id,
        expected_path,
        _,
    ) in CORRECT_DEVICE_DESCRIPTORS_CNAME_DNS:
        assert (expected_fs_id, expected_path, None) == dns_resolver.match_device(
            config, device, DEFAULT_NFS_OPTIONS
        )
    utils.assert_called(get_dns_name_mock)
    utils.assert_called(getaddrinfo_mock)


def test_match_device_ipv6_only_mount_target_with_az(mocker):
    """IPv6-only mount target with AZ in the resolved FQDN."""
    dns_name = "us-east-1a.fs-deadbeef.efs.us-east-1.amazonaws.com"
    ipv6_addr = "2600:1f16:1090:8802:228c:6404:76f8:e3c5"
    config = _get_mock_config()
    get_dns_name_mock = mocker.patch(
        "mount_efs.dns_resolver.get_dns_name",
        return_value=dns_name,
    )
    getaddrinfo_mock = mocker.patch(
        "socket.getaddrinfo",
        return_value=_mock_getaddrinfo_return(
            dns_name, family=socket.AF_INET6, ip=ipv6_addr
        ),
    )

    for device, (
        expected_fs_id,
        expected_path,
        _,
    ) in CORRECT_DEVICE_DESCRIPTORS_CNAME_DNS_WITH_AZ:
        assert (expected_fs_id, expected_path, DEFAULT_AZ) == dns_resolver.match_device(
            config, device, OPTIONS_WITH_AZ
        )
    utils.assert_called(get_dns_name_mock)
    utils.assert_called(getaddrinfo_mock)


# --- ARN support tests ---


def test_match_device_efs_arn():
    config = _get_mock_config()
    arn = "arn:aws:elasticfilesystem:us-east-1:123456789012:file-system/fs-deadbeef"
    fs_id, path, az = dns_resolver.match_device(config, arn, {})
    assert fs_id == "fs-deadbeef"
    assert path == "/"
    assert az is None


def test_match_device_efs_arn_with_path():
    config = _get_mock_config()
    arn = "arn:aws:elasticfilesystem:us-east-1:123456789012:file-system/fs-deadbeef:/some/subpath"
    fs_id, path, az = dns_resolver.match_device(config, arn, {})
    assert fs_id == "fs-deadbeef"
    assert path == "/some/subpath"
    assert az is None


def test_match_device_efs_arn_china():
    config = _get_mock_config()
    arn = "arn:aws-cn:elasticfilesystem:cn-north-1:123456789012:file-system/fs-deadbeef"
    fs_id, path, az = dns_resolver.match_device(config, arn, {})
    assert fs_id == "fs-deadbeef"
    assert path == "/"
    assert az is None


def test_match_device_efs_arn_stores_on_context(setup):
    config = _get_mock_config()
    arn = "arn:aws:elasticfilesystem:us-west-2:123456789012:file-system/fs-deadbeef"
    dns_resolver.match_device(config, arn, {})
    assert setup.fs_arn == arn


def test_match_device_fs_id_does_not_set_arn_on_context(setup):
    config = _get_mock_config()
    dns_resolver.match_device(config, "fs-deadbeef", {})
    assert setup.fs_arn is None


def test_match_device_efs_arn_region_conflict():
    """If -o region= conflicts with ARN region, fatal_error."""
    config = _get_mock_config()
    arn = "arn:aws:elasticfilesystem:us-west-2:123456789012:file-system/fs-deadbeef"
    options = {"region": "us-east-1"}
    with pytest.raises(SystemExit):
        dns_resolver.match_device(config, arn, options)


def test_match_device_efs_arn_region_matches():
    """If -o region= matches ARN region, no error."""
    config = _get_mock_config()
    arn = "arn:aws:elasticfilesystem:us-east-1:123456789012:file-system/fs-deadbeef"
    options = {"region": "us-east-1"}
    fs_id, path, az = dns_resolver.match_device(config, arn, options)
    assert fs_id == "fs-deadbeef"


def test_match_device_efs_arn_sets_region_in_options():
    """If no -o region= is set, ARN region is injected into options."""
    config = _get_mock_config()
    arn = "arn:aws:elasticfilesystem:us-west-2:123456789012:file-system/fs-deadbeef"
    options = {}
    dns_resolver.match_device(config, arn, options)
    assert options["region"] == "us-west-2"


def test_match_device_efs_arn_rejects_az_option():
    """The 'az' mount option (AZ name) is not supported with ARN."""
    config = _get_mock_config()
    arn = "arn:aws:elasticfilesystem:us-east-1:123456789012:file-system/fs-deadbeef"
    options = {"az": "us-east-1a"}
    with pytest.raises(SystemExit):
        dns_resolver.match_device(config, arn, options)


def test_match_device_efs_arn_with_colon_in_path():
    """Paths containing colons should be handled correctly."""
    config = _get_mock_config()
    arn = "arn:aws:elasticfilesystem:us-east-1:123456789012:file-system/fs-deadbeef:/path/with:colon/file"
    fs_id, path, az = dns_resolver.match_device(config, arn, {})
    assert fs_id == "fs-deadbeef"
    assert path == "/path/with:colon/file"
    assert az is None


def test_match_device_efs_arn_rejects_s3files_service():
    """S3Files ARN should be rejected by EFS mount."""
    config = _get_mock_config()
    arn = "arn:aws:s3files:us-east-1:123456789012:file-system/fs-deadbeef"
    with pytest.raises(SystemExit):
        dns_resolver.match_device(config, arn, {})


# --- S3 Files ARN support tests ---


@pytest.fixture
def s3files_context(mocker):
    mocker.patch(
        "mount_s3files.dns_resolver.get_target_region", return_value=DEFAULT_REGION
    )
    mount_context = context.MountContext()
    mount_context.reset()
    mount_context.fqdn_regex_pattern = mount_s3files.FQDN_REGEX_PATTERN
    mount_context.service = efs_utils_common.constants.S3FILES_SERVICE_NAME
    yield mount_context
    mount_context.reset()


def test_match_device_s3files_arn(s3files_context):
    config = _get_mock_config()
    arn = "arn:aws:s3files:us-east-1:123456789012:file-system/fs-deadbeef"
    fs_id, path, az = s3files_dns_resolver.match_device(config, arn, {})
    assert fs_id == "fs-deadbeef"
    assert path == "/"
    assert az is None


def test_match_device_s3files_arn_rejects_efs_service(s3files_context):
    """EFS ARN should be rejected by S3 Files mount."""
    config = _get_mock_config()
    arn = "arn:aws:elasticfilesystem:us-east-1:123456789012:file-system/fs-deadbeef"
    with pytest.raises(SystemExit):
        s3files_dns_resolver.match_device(config, arn, {})
