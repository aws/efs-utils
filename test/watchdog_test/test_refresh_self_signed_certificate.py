# Copyright 2017-2018 Amazon.com, Inc. and its affiliates. All Rights Reserved.
#
# Licensed under the MIT License. See the LICENSE accompanying this file
# for the specific language governing permissions and limitations under
# the License.
import errno
import hashlib
import json
import logging
import os
import subprocess
from datetime import datetime, timedelta, timezone
from typing import Optional
from unittest.mock import MagicMock

import pytest

import efs_utils_common
import efs_utils_common.certificate_utils as certificate_utils
import efs_utils_common.constants as constants
import efs_utils_common.context as context
import efs_utils_common.file_utils as file_utils
import watchdog

try:
    import ConfigParser
except ImportError:
    from configparser import ConfigParser

DT_PATTERN = watchdog.CERT_DATETIME_FORMAT
FS_ID = "fs-deadbeef"
SERVICE = "elasticfilesystem"
COMMON_NAME = "fs-deadbeef.efs.us-east-1.amazonaws.com"
PID = 1234
STATE_FILE = "stunnel-config.fs-deadbeef.mount.dir.12345"
MOUNT_NAME = "fs-deadbeef.mount.dir.12345"
REGION = "us-east-1"
AP_ID = "fsap-0123456789abcdef0"
BAD_AP_ID_INCORRECT_START = "bad-fsap-0123456789abc"
BAD_AP_ID_TOO_SHORT = "fsap-0123456789abcdef"
BAD_AP_ID_BAD_CHAR = "fsap-0123456789abcdefg"
CREDENTIALS_SOURCE = "credentials:default"
ACCESS_KEY_ID_VAL = "AKIAIOSFODNN7EXAMPLE"
SECRET_ACCESS_KEY_VAL = "FAKE_AWS_SECRET_ACCESS_KEY"
SESSION_TOKEN_VAL = "FAKEwJalrXUtnFEMIK7MDENGbPxRfiCYEXAMPLEKEY"
FIXED_DT = datetime(2000, 1, 1, 12, 0, 0, tzinfo=timezone.utc)
CLIENT_INFO = {"source": "test", "efs_utils_version": watchdog.VERSION}
CREDENTIALS = {
    "AccessKeyId": ACCESS_KEY_ID_VAL,
    "SecretAccessKey": SECRET_ACCESS_KEY_VAL,
    "Token": SESSION_TOKEN_VAL,
}
PUBLIC_KEY_BODY = (
    "-----BEGIN PUBLIC KEY-----\nMIIBojANBgkqhkiG9w0BAQEFAAOCAY8AMIIBigKCAYEArGJgJTTwefL+jHV8A9EM\npX56n3Z"
    "JczM+4iPPSnledJzBcUO1VF+j6TOzy39BWBtvRjSs0nqd5wqw+1xHawhh\ndJF5KsqMNGcP/y9fLi9Bm1vInHfQVan4NhXWh8S"
    "NbRZM1tNZV5/k+VnFur6ACHwq\neWppGXkGBASL0zG0MiCbOVMkwfv/E69APVC6ljnPXBWaDuggAClYheTv5RIU4wD1\nc1nohR"
    "b0ZHyfZjELjnqLfY0eOqY+msQXzP0eUmZXCMvUkGxi5DJnNVKhw5y96QbB\nRFO5ImQXpNsQmp8F9Ih1RIxNsl4csaEuK+/Zo"
    "J68vR47oQNtPp1PjdIwcnQ3cOvO\nHMxulMX21Fd/e9TsnqISOTOyebmYFgaHczg4JVu5lV699+7QWJm1a7M4ab0WgVVR\nz27J0"
    "Lx/691MZB4TbGoEIFza30/sk6uTPxAzebzCaroXzT7uA6TIRtRpxt4X9a+4\n6GhfgR5RJfFMb8rPGmaKWqA2YkTsZzRGHhbAzs"
    "J/nEstAgMBAAE=\n-----END PUBLIC KEY-----"
)


@pytest.fixture(autouse=True)
def setup(mocker):
    mount_context = context.MountContext()
    mount_context.reset()
    mount_context.service = "elasticfilesystem"
    mount_context.mount_type = constants.MOUNT_TYPE_EFS
    mount_context.config_file_path = constants.CONFIG_FILE
    mocker.patch("socket.gethostbyname")
    mocker.patch(
        "efs_utils_common.metadata.get_region_from_instance_metadata",
        return_value=REGION,
    )
    mocker.patch("efs_utils_common.metadata.get_target_region", return_value=REGION)
    mocker.patch(
        "efs_utils_common.aws_credentials.get_aws_security_credentials",
        return_value=CREDENTIALS,
    )
    mocker.patch("watchdog.get_aws_security_credentials", return_value=CREDENTIALS)
    yield mount_context


def _get_config(certificate_renewal_interval=60, client_info=None):
    try:
        config = ConfigParser.SafeConfigParser()
    except AttributeError:
        config = ConfigParser()
    config.add_section(efs_utils_common.constants.CONFIG_SECTION)
    config.set(efs_utils_common.constants.CONFIG_SECTION, "state_file_dir_mode", "0755")
    config.set(
        efs_utils_common.constants.CONFIG_SECTION,
        "dns_name_format",
        "{fs_id}.efs.{region}.amazonaws.com",
    )
    config.add_section(watchdog.CONFIG_SECTION)
    config.set(
        watchdog.CONFIG_SECTION,
        "tls_cert_renewal_interval_min",
        str(certificate_renewal_interval),
    )
    if client_info:
        config.add_section(watchdog.CLIENT_INFO_SECTION)
        for key, value in client_info.items():
            config.set(watchdog.CLIENT_INFO_SECTION, key, value)
    return config


def _get_mock_private_key_path(mocker, tmpdir):
    pk_path = os.path.join(str(tmpdir), "privateKey.pem")
    mocker.patch(
        "efs_utils_common.certificate_utils.get_private_key_path", return_value=pk_path
    )
    mocker.patch("watchdog.get_private_key_path", return_value=pk_path)
    return pk_path


def _create_certificate_and_state(
    tls_dict,
    temp_dir,
    pk_path,
    timestamp,
    security_credentials=None,
    credentials_source=None,
    ap_id=None,
    remove_cert=False,
    client_info=None,
    mount_name=MOUNT_NAME,
):
    config = _get_config()
    good_ap_id = AP_ID if ap_id else None
    certificate_utils.create_certificate(
        config,
        mount_name,
        COMMON_NAME,
        REGION,
        FS_ID,
        security_credentials,
        good_ap_id,
        client_info,
        base_path=str(temp_dir),
    )

    assert os.path.exists(pk_path)
    assert os.path.exists(os.path.join(tls_dict["mount_dir"], "request.csr"))
    assert os.path.exists(os.path.join(tls_dict["mount_dir"], "certificate.pem"))

    public_key_present = (
        os.path.exists(os.path.join(tls_dict["mount_dir"], "publicKey.pem"))
        if security_credentials
        else not os.path.exists(os.path.join(tls_dict["mount_dir"], "publicKey.pem"))
    )
    assert public_key_present

    state = {
        "pid": PID,
        "commonName": COMMON_NAME,
        "certificate": os.path.join(tls_dict["mount_dir"], "certificate.pem"),
        "certificateCreationTime": timestamp,
        "mountStateDir": mount_name,
        "region": REGION,
        "fsId": FS_ID,
        "privateKey": pk_path,
    }

    if credentials_source:
        state["awsCredentialsMethod"] = credentials_source

    if ap_id:
        state["accessPoint"] = ap_id

    with open(os.path.join(temp_dir, STATE_FILE), "w+") as f:
        f.write(json.dumps(state))

    if remove_cert:
        os.remove(os.path.join(tls_dict["mount_dir"], "certificate.pem"))
        assert not os.path.exists(
            os.path.join(tls_dict["mount_dir"], "certificate.pem")
        )

    return state


def _create_ca_conf_helper(
    mocker, tmpdir, current_time, iam=True, ap=True, client_info=True
):
    config = _get_config()
    tls_dict = certificate_utils.tls_paths_dictionary(MOUNT_NAME, str(tmpdir))
    file_utils.create_required_directory({}, tls_dict["mount_dir"])
    tls_dict["certificate_path"] = os.path.join(tls_dict["mount_dir"], "config.conf")
    tls_dict["private_key"] = os.path.join(tls_dict["mount_dir"], "privateKey.pem")
    tls_dict["public_key"] = os.path.join(tls_dict["mount_dir"], "publicKey.pem")

    if iam:
        with open(tls_dict["public_key"], "w") as f:
            f.write(PUBLIC_KEY_BODY)

    mocker.patch("watchdog.get_aws_security_credentials", return_value=CREDENTIALS)
    credentials = "dummy:lookup" if iam else None
    ap_id = AP_ID if ap else None
    client_info = CLIENT_INFO if client_info else None
    full_config_body, _ = watchdog.create_ca_conf(
        config,
        tls_dict["certificate_path"],
        COMMON_NAME,
        tls_dict["mount_dir"],
        tls_dict["private_key"],
        current_time,
        REGION,
        FS_ID,
        credentials,
        SERVICE,
        ap_id,
        client_info,
    )
    assert os.path.exists(tls_dict["certificate_path"])

    return tls_dict, full_config_body


def _test_refresh_certificate_helper(
    mocker,
    tmpdir,
    caplog,
    minutes_back,
    renewal_interval=60,
    with_iam=True,
    with_ap=True,
):
    mocker.patch("watchdog.get_utc_now", return_value=FIXED_DT)
    config = _get_config(certificate_renewal_interval=renewal_interval)
    pk_path = _get_mock_private_key_path(mocker, tmpdir)
    minutes_back = (FIXED_DT - timedelta(minutes=minutes_back)).strftime(DT_PATTERN)
    tls_dict = watchdog.tls_paths_dictionary(MOUNT_NAME, str(tmpdir))

    if not with_iam and with_ap:
        state = _create_certificate_and_state(
            tls_dict, str(tmpdir), pk_path, minutes_back, ap_id=AP_ID
        )
    elif with_iam and not with_ap:
        state = _create_certificate_and_state(
            tls_dict,
            str(tmpdir),
            pk_path,
            minutes_back,
            security_credentials=CREDENTIALS,
            credentials_source=CREDENTIALS_SOURCE,
        )
    else:
        state = _create_certificate_and_state(
            tls_dict,
            str(tmpdir),
            pk_path,
            minutes_back,
            security_credentials=CREDENTIALS,
            credentials_source=CREDENTIALS_SOURCE,
            ap_id=AP_ID,
        )

    watchdog.check_certificate(
        config, state, str(tmpdir), STATE_FILE, SERVICE, base_path=str(tmpdir)
    )

    with open(os.path.join(str(tmpdir), STATE_FILE), "r") as state_json:
        state = json.load(state_json)

    if not with_iam and with_ap:
        assert state["accessPoint"] == AP_ID
        assert not state.get("awsCredentialsMethod")
        assert not os.path.exists(os.path.join(tls_dict["mount_dir"], "publicKey.pem"))
    elif with_iam and not with_ap:
        assert "accessPoint" not in state
        assert state["awsCredentialsMethod"] == CREDENTIALS_SOURCE
        assert os.path.exists(os.path.join(tls_dict["mount_dir"], "publicKey.pem"))
    else:
        assert state["accessPoint"] == AP_ID
        assert state["awsCredentialsMethod"] == CREDENTIALS_SOURCE
        assert os.path.exists(os.path.join(tls_dict["mount_dir"], "publicKey.pem"))

    assert datetime.strptime(
        state["certificateCreationTime"], DT_PATTERN
    ) > datetime.strptime(minutes_back, DT_PATTERN)
    assert os.path.exists(pk_path)
    assert os.path.exists(os.path.join(tls_dict["mount_dir"], "request.csr"))
    assert os.path.exists(os.path.join(tls_dict["mount_dir"], "certificate.pem"))

    return caplog


def test_do_not_refresh_self_signed_certificate(mocker, tmpdir):
    mocker.patch("watchdog.get_utc_now", return_value=FIXED_DT)
    config = _get_config()
    pk_path = _get_mock_private_key_path(mocker, tmpdir)
    current_time_formatted = FIXED_DT.strftime(DT_PATTERN)
    tls_dict = watchdog.tls_paths_dictionary(MOUNT_NAME, str(tmpdir))
    state = _create_certificate_and_state(
        tls_dict, str(tmpdir), pk_path, current_time_formatted, ap_id=AP_ID
    )

    watchdog.check_certificate(
        config, state, str(tmpdir), STATE_FILE, SERVICE, base_path=str(tmpdir)
    )

    with open(os.path.join(str(tmpdir), STATE_FILE), "r") as state_json:
        state = json.load(state_json)

    assert datetime.strptime(
        state["certificateCreationTime"], DT_PATTERN
    ) == datetime.strptime(current_time_formatted, DT_PATTERN)
    assert state["accessPoint"] == AP_ID
    assert not state.get("awsCredentialsMethod")
    assert os.path.exists(pk_path)
    assert not os.path.exists(os.path.join(tls_dict["mount_dir"], "publicKey.pem"))
    assert os.path.exists(os.path.join(tls_dict["mount_dir"], "request.csr"))
    assert os.path.exists(os.path.join(tls_dict["mount_dir"], "certificate.pem"))


def test_do_not_refresh_self_signed_certificate_bad_ap_id_incorrect_start(
    mocker, tmpdir, caplog
):
    caplog.set_level(logging.ERROR)
    mocker.patch("watchdog.get_utc_now", return_value=FIXED_DT)
    config = _get_config()
    pk_path = _get_mock_private_key_path(mocker, tmpdir)
    four_hours_back = (FIXED_DT - timedelta(hours=4)).strftime(DT_PATTERN)
    tls_dict = watchdog.tls_paths_dictionary(MOUNT_NAME, str(tmpdir))
    state = _create_certificate_and_state(
        tls_dict,
        str(tmpdir),
        pk_path,
        four_hours_back,
        ap_id=BAD_AP_ID_INCORRECT_START,
        remove_cert=True,
    )

    watchdog.check_certificate(
        config, state, str(tmpdir), STATE_FILE, SERVICE, base_path=str(tmpdir)
    )

    assert datetime.strptime(
        state["certificateCreationTime"], DT_PATTERN
    ) == datetime.strptime(four_hours_back, DT_PATTERN)
    assert not state["accessPoint"] == AP_ID
    assert (
        'Access Point ID "%s" has been changed in the state file to a malformed format'
        % BAD_AP_ID_INCORRECT_START
        in caplog.text
    )


def test_do_not_refresh_self_signed_certificate_bad_ap_id_too_short(
    mocker, tmpdir, caplog
):
    caplog.set_level(logging.ERROR)
    mocker.patch("watchdog.get_utc_now", return_value=FIXED_DT)
    config = _get_config()
    pk_path = _get_mock_private_key_path(mocker, tmpdir)
    four_hours_back = (FIXED_DT - timedelta(hours=4)).strftime(DT_PATTERN)
    tls_dict = watchdog.tls_paths_dictionary(MOUNT_NAME, str(tmpdir))
    state = _create_certificate_and_state(
        tls_dict,
        str(tmpdir),
        pk_path,
        four_hours_back,
        ap_id=BAD_AP_ID_TOO_SHORT,
        remove_cert=True,
    )

    watchdog.check_certificate(
        config, state, str(tmpdir), STATE_FILE, SERVICE, base_path=str(tmpdir)
    )

    assert datetime.strptime(
        state["certificateCreationTime"], DT_PATTERN
    ) == datetime.strptime(four_hours_back, DT_PATTERN)
    assert not state["accessPoint"] == AP_ID
    assert (
        'Access Point ID "%s" has been changed in the state file to a malformed format'
        % BAD_AP_ID_TOO_SHORT
        in caplog.text
    )


def test_do_not_refresh_self_signed_certificate_bad_ap_id_bad_char(
    mocker, tmpdir, caplog
):
    caplog.set_level(logging.ERROR)
    mocker.patch("watchdog.get_utc_now", return_value=FIXED_DT)
    config = _get_config()
    pk_path = _get_mock_private_key_path(mocker, tmpdir)
    four_hours_back = (FIXED_DT - timedelta(hours=4)).strftime(DT_PATTERN)
    tls_dict = watchdog.tls_paths_dictionary(MOUNT_NAME, str(tmpdir))
    state = _create_certificate_and_state(
        tls_dict,
        str(tmpdir),
        pk_path,
        four_hours_back,
        ap_id=BAD_AP_ID_BAD_CHAR,
        remove_cert=True,
    )

    watchdog.check_certificate(
        config, state, str(tmpdir), STATE_FILE, SERVICE, base_path=str(tmpdir)
    )

    assert datetime.strptime(
        state["certificateCreationTime"], DT_PATTERN
    ) == datetime.strptime(four_hours_back, DT_PATTERN)
    assert not state["accessPoint"] == AP_ID
    assert (
        'Access Point ID "%s" has been changed in the state file to a malformed format'
        % BAD_AP_ID_BAD_CHAR
        in caplog.text
    )


def test_recreate_missing_self_signed_certificate(mocker, tmpdir):
    mocker.patch("watchdog.get_utc_now", return_value=FIXED_DT)
    config = _get_config()
    pk_path = _get_mock_private_key_path(mocker, tmpdir)
    four_hours_back = (FIXED_DT - timedelta(hours=4)).strftime(DT_PATTERN)
    tls_dict = watchdog.tls_paths_dictionary(MOUNT_NAME, str(tmpdir))
    state = _create_certificate_and_state(
        tls_dict, str(tmpdir), pk_path, four_hours_back, ap_id=AP_ID, remove_cert=True
    )

    watchdog.check_certificate(
        config, state, str(tmpdir), STATE_FILE, SERVICE, base_path=str(tmpdir)
    )

    assert datetime.strptime(
        state["certificateCreationTime"], DT_PATTERN
    ) > datetime.strptime(four_hours_back, DT_PATTERN)

    assert state["accessPoint"] == AP_ID
    assert not state.get("awsCredentialsMethod")
    assert os.path.exists(pk_path)
    assert not os.path.exists(os.path.join(tls_dict["mount_dir"], "publicKey.pem"))
    assert os.path.exists(os.path.join(tls_dict["mount_dir"], "request.csr"))
    assert os.path.exists(os.path.join(tls_dict["mount_dir"], "certificate.pem"))


def test_refresh_self_signed_certificate_without_iam_with_ap_id(mocker, caplog, tmpdir):
    _test_refresh_certificate_helper(mocker, tmpdir, caplog, 240, with_iam=False)


def test_refresh_self_signed_certificate_with_iam_without_ap_id(mocker, caplog, tmpdir):
    _test_refresh_certificate_helper(mocker, tmpdir, caplog, 240, with_ap=False)


def test_refresh_self_signed_certificate_with_iam_with_ap_id(mocker, caplog, tmpdir):
    _test_refresh_certificate_helper(mocker, tmpdir, caplog, 240)


def test_refresh_self_signed_certificate_custom_renewal_interval(
    mocker, caplog, tmpdir
):
    _test_refresh_certificate_helper(mocker, tmpdir, caplog, 45, renewal_interval=30)


def test_refresh_self_signed_certificate_invalid_refresh_interval(
    mocker, caplog, tmpdir
):
    caplog.set_level(logging.WARNING)
    caplog = _test_refresh_certificate_helper(
        mocker, tmpdir, caplog, 240, renewal_interval="not_an_int"
    )

    assert (
        'Bad tls_cert_renewal_interval_min value, "not_an_int", in config file "/etc/amazon/efs/efs-utils.conf". Defaulting'
        " to 60 minutes." in caplog.text
    )


def test_refresh_self_signed_certificate_too_low_refresh_interval(
    mocker, caplog, tmpdir
):
    caplog.set_level(logging.WARNING)
    caplog = _test_refresh_certificate_helper(
        mocker, tmpdir, caplog, 240, renewal_interval=0
    )

    assert (
        'tls_cert_renewal_interval_min value in config file "/etc/amazon/efs/efs-utils.conf" is lower than 1 minute. '
        "Defaulting to 60 minutes." in caplog.text
    )


def test_refresh_self_signed_certificate_send_sighup(mocker, tmpdir, caplog):
    caplog.set_level(logging.INFO)
    process_group = "fake_pg"

    mocker.patch("watchdog.is_mount_stunnel_proc_running", return_value=True)
    mocker.patch("os.getpgid", return_value=process_group)
    mocker.patch("os.killpg")

    config = _get_config()
    pk_path = _get_mock_private_key_path(mocker, tmpdir)
    four_hours_back = (datetime.now(timezone.utc) - timedelta(hours=4)).strftime(
        DT_PATTERN
    )
    tls_dict = watchdog.tls_paths_dictionary(MOUNT_NAME, str(tmpdir))
    state = _create_certificate_and_state(
        tls_dict, str(tmpdir), pk_path, four_hours_back, ap_id=AP_ID
    )

    watchdog.check_certificate(
        config, state, str(tmpdir), STATE_FILE, SERVICE, base_path=str(tmpdir)
    )

    # SIGHUP signal is 1
    assert "1" in caplog.text
    assert "PID: %d, group ID: %s" % (PID, process_group) in caplog.text


def test_refresh_self_signed_certificate_pid_not_running(mocker, tmpdir, caplog):
    caplog.set_level(logging.WARN)

    mocker.patch("watchdog.is_mount_stunnel_proc_running", return_value=False)

    config = _get_config()
    pk_path = _get_mock_private_key_path(mocker, tmpdir)
    four_hours_back = (datetime.now(timezone.utc) - timedelta(hours=4)).strftime(
        DT_PATTERN
    )
    tls_dict = watchdog.tls_paths_dictionary(MOUNT_NAME, str(tmpdir))
    state = _create_certificate_and_state(
        tls_dict, str(tmpdir), pk_path, four_hours_back, False, ap_id=AP_ID
    )

    watchdog.check_certificate(
        config, state, str(tmpdir), STATE_FILE, SERVICE, base_path=str(tmpdir)
    )

    assert "TLS tunnel is not running for" in caplog.text


def test_create_canonical_request_without_token(mocker):
    mocker.patch("watchdog.get_utc_now", return_value=FIXED_DT)
    public_key_hash = "fake_public_key_hash"
    canonical_request_out = watchdog.create_canonical_request(
        public_key_hash, FIXED_DT, ACCESS_KEY_ID_VAL, REGION, FS_ID, SERVICE
    )

    assert (
        "GET\n/\nAction=Connect&PublicKeyHash=fake_public_key_hash&X-Amz-Algorithm=AWS4-HMAC-SHA256&X-Amz-Credential="
        "AKIAIOSFODNN7EXAMPLE%2F20000101%2Fus-east-1%2Felasticfilesystem%2Faws4_request&X-Amz-Date=20000101T120000Z&"
        "X-Amz-Expires=86400&X-Amz-SignedHeaders=host\nhost:fs-deadbeef\nhost\n"
        "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        == canonical_request_out
    )


def test_create_canonical_request_with_token(mocker):
    mocker.patch("watchdog.get_utc_now", return_value=FIXED_DT)
    public_key_hash = "fake_public_key_hash"
    canonical_request_out = watchdog.create_canonical_request(
        public_key_hash,
        FIXED_DT,
        ACCESS_KEY_ID_VAL,
        REGION,
        FS_ID,
        SERVICE,
        SESSION_TOKEN_VAL,
    )

    assert (
        "GET\n/\nAction=Connect&PublicKeyHash=fake_public_key_hash&X-Amz-Algorithm=AWS4-HMAC-SHA256&X-Amz-Credential="
        "AKIAIOSFODNN7EXAMPLE%2F20000101%2Fus-east-1%2Felasticfilesystem%2Faws4_request&X-Amz-Date=20000101T120000Z&"
        "X-Amz-Expires=86400&X-Amz-Security-Token=FAKEwJalrXUtnFEMIK7MDENGbPxRfiCYEXAMPLEKEY&X-Amz-SignedHeaders=host"
        "\nhost:fs-deadbeef\nhost"
        "\ne3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        == canonical_request_out
    )


def test_get_public_key_sha1(tmpdir):
    fake_public_key_filename = "fake_public_key.pem"
    fake_public_key_path = os.path.join(str(tmpdir), fake_public_key_filename)
    tmpdir.join(fake_public_key_filename).write(PUBLIC_KEY_BODY)

    sha1_result = watchdog.get_public_key_sha1(fake_public_key_path)

    assert sha1_result == "d9c2a68f2c4de49982e310d95e539a89abd6bc13"


def test_get_public_key_sha1_returns_none_when_openssl_fails(mocker, tmpdir):
    fake_public_key_filename = "fake_public_key.pem"
    fake_public_key_path = os.path.join(str(tmpdir), fake_public_key_filename)
    tmpdir.join(fake_public_key_filename).write(PUBLIC_KEY_BODY)
    mocker.patch("watchdog.subprocess_call", return_value=None)

    assert watchdog.get_public_key_sha1(fake_public_key_path) is None


def test_subprocess_call_returns_none_when_spawn_times_out(mocker):
    mocker.patch(
        "watchdog.popen_with_spawn_deadline",
        side_effect=watchdog.SpawnTimeoutError("did not exec"),
    )

    assert watchdog.subprocess_call(["openssl", "version"], "Failed") is None


def test_subprocess_call_kills_command_that_times_out(mocker):
    process = MagicMock()
    process.communicate.side_effect = [
        subprocess.TimeoutExpired("openssl", watchdog.OPENSSL_TIMEOUT_SEC),
        (b"", b""),
    ]
    mocker.patch("watchdog.popen_with_spawn_deadline", return_value=process)

    assert watchdog.subprocess_call(["openssl", "genpkey"], "Failed") is None
    process.kill.assert_called_once()
    assert 2 == process.communicate.call_count


def test_create_string_to_sign(mocker):
    mocker.patch("watchdog.get_utc_now", return_value=FIXED_DT)
    canonical_request = "canonical_request"

    string_to_sign_output = watchdog.create_string_to_sign(
        canonical_request, FIXED_DT, REGION, SERVICE
    )

    assert (
        "AWS4-HMAC-SHA256\n20000101T120000Z\n20000101/us-east-1/elasticfilesystem/aws4_request\n"
        "572b1e335109068b81e4def81524c5fe5d0e385143b5656cbf2f7c88e5c1a51e"
        == string_to_sign_output
    )


def test_calculate_signature(mocker):
    mocker.patch("watchdog.get_utc_now", return_value=FIXED_DT)
    string_to_sign = "string_to_sign"

    signature_output = watchdog.calculate_signature(
        string_to_sign, FIXED_DT, SECRET_ACCESS_KEY_VAL, REGION, SERVICE
    )

    assert (
        "6aa643803d4a1b07c5ac87bff96347ef28dab1cb5a5c5d63969c90ca11454c4a"
        == signature_output
    )


def test_recreate_certificate_primary_assets_created(mocker, tmpdir):
    config = _get_config()
    pk_path = _get_mock_private_key_path(mocker, tmpdir)
    tls_dict = watchdog.tls_paths_dictionary(MOUNT_NAME, str(tmpdir))
    watchdog.recreate_certificate(
        config,
        MOUNT_NAME,
        COMMON_NAME,
        FS_ID,
        None,
        AP_ID,
        REGION,
        SERVICE,
        base_path=str(tmpdir),
    )
    assert os.path.exists(pk_path)
    assert not os.path.exists(os.path.join(tls_dict["mount_dir"], "publicKey.pem"))
    assert os.path.exists(os.path.join(tls_dict["mount_dir"], "request.csr"))
    assert os.path.exists(os.path.join(tls_dict["mount_dir"], "certificate.pem"))


def _test_recreate_certificate_with_valid_client_source_config(
    mocker, tmpdir, client_source
):
    config = _get_config(client_info={"source": client_source})
    pk_path = _get_mock_private_key_path(mocker, tmpdir)
    tls_dict = watchdog.tls_paths_dictionary(MOUNT_NAME, str(tmpdir))
    tmp_config_path = os.path.join(str(tmpdir), MOUNT_NAME, "tmpConfig")
    current_time = file_utils.get_utc_now()
    watchdog.recreate_certificate(
        config,
        MOUNT_NAME,
        COMMON_NAME,
        FS_ID,
        CREDENTIALS,
        AP_ID,
        REGION,
        SERVICE,
        base_path=str(tmpdir),
    )

    expected_client_info = {
        "source": client_source,
        "efs_utils_version": watchdog.VERSION,
    }

    with open(os.path.join(tls_dict["mount_dir"], "config.conf")) as f:
        conf_body = f.read()
        recreated_conf_body, _ = watchdog.create_ca_conf(
            config,
            tmp_config_path,
            COMMON_NAME,
            tls_dict["mount_dir"],
            pk_path,
            current_time,
            REGION,
            FS_ID,
            CREDENTIALS,
            SERVICE,
            AP_ID,
            expected_client_info,
        )
        assert conf_body == recreated_conf_body
    assert os.path.exists(pk_path)
    assert os.path.exists(os.path.join(tls_dict["mount_dir"], "publicKey.pem"))
    assert os.path.exists(os.path.join(tls_dict["mount_dir"], "request.csr"))
    assert os.path.exists(os.path.join(tls_dict["mount_dir"], "certificate.pem"))


def test_recreate_certificate_with_valid_client_source(mocker, tmpdir):
    _test_recreate_certificate_with_valid_client_source_config(mocker, tmpdir, "TEST")


def _test_recreate_certificate_with_invalid_client_source_config(
    mocker, tmpdir, client_source
):
    mocker.patch("watchdog.check_if_running_on_macos", return_value=False)
    config = (
        _get_config(client_info={"source": client_source})
        if client_source
        else _get_config()
    )
    pk_path = _get_mock_private_key_path(mocker, tmpdir)
    tls_dict = watchdog.tls_paths_dictionary(MOUNT_NAME, str(tmpdir))
    tmp_config_path = os.path.join(str(tmpdir), MOUNT_NAME, "tmpConfig")
    current_time = file_utils.get_utc_now()
    watchdog.recreate_certificate(
        config,
        MOUNT_NAME,
        COMMON_NAME,
        FS_ID,
        CREDENTIALS,
        AP_ID,
        REGION,
        SERVICE,
        base_path=str(tmpdir),
    )

    # Any invalid or not given client source should be marked as unknown
    expected_client_info = {"source": "unknown", "efs_utils_version": watchdog.VERSION}

    with open(os.path.join(tls_dict["mount_dir"], "config.conf")) as f:
        conf_body = f.read()
        recreated_conf_body, _ = watchdog.create_ca_conf(
            config,
            tmp_config_path,
            COMMON_NAME,
            tls_dict["mount_dir"],
            pk_path,
            current_time,
            REGION,
            FS_ID,
            CREDENTIALS,
            SERVICE,
            AP_ID,
            expected_client_info,
        )
        assert conf_body == recreated_conf_body
    assert os.path.exists(pk_path)
    assert os.path.exists(os.path.join(tls_dict["mount_dir"], "publicKey.pem"))
    assert os.path.exists(os.path.join(tls_dict["mount_dir"], "request.csr"))
    assert os.path.exists(os.path.join(tls_dict["mount_dir"], "certificate.pem"))


def test_certificate_with_iam_with_ap_with_none_client_source_config(mocker, tmpdir):
    _test_recreate_certificate_with_invalid_client_source_config(mocker, tmpdir, None)


def test_certificate_with_iam_with_ap_with_empty_client_source_config(mocker, tmpdir):
    _test_recreate_certificate_with_invalid_client_source_config(mocker, tmpdir, "")


def test_certificate_with_iam_with_ap_with_long_client_source_config(mocker, tmpdir):
    _test_recreate_certificate_with_invalid_client_source_config(
        mocker, tmpdir, "a" * 101
    )


def test_create_ca_supporting_dirs(tmpdir):
    config = _get_config()
    tls_dict = watchdog.tls_paths_dictionary(MOUNT_NAME, str(tmpdir))
    watchdog.ca_dirs_check(config, tls_dict["database_dir"], tls_dict["certs_dir"])
    assert os.path.exists(tls_dict["database_dir"])
    assert os.path.exists(tls_dict["certs_dir"])


def test_create_ca_supporting_files(tmpdir):
    config = _get_config()
    tls_dict = watchdog.tls_paths_dictionary(MOUNT_NAME, str(tmpdir))
    index = tls_dict["index"]
    index_attr = tls_dict["index_attr"]
    serial = tls_dict["serial"]
    rand = tls_dict["rand"]

    watchdog.ca_dirs_check(config, tls_dict["database_dir"], tls_dict["certs_dir"])
    watchdog.ca_supporting_files_check(index, index_attr, serial, rand)
    with open(index_attr, "r") as index_attr_file:
        index_attr_content = index_attr_file.read()
    with open(serial, "r") as serial_file:
        serial_content = serial_file.read()

    assert os.path.exists(index)
    assert os.path.exists(index_attr)
    assert os.path.exists(serial)
    assert os.path.exists(rand)

    assert "unique_subject = no" == index_attr_content
    assert "00" == serial_content


def test_create_ca_supporting_files_repairs_empty_index_attr(tmpdir):
    config = _get_config()
    tls_dict = watchdog.tls_paths_dictionary(MOUNT_NAME, str(tmpdir))
    watchdog.ca_dirs_check(config, tls_dict["database_dir"], tls_dict["certs_dir"])
    # An interrupted write (for example on ENOSPC) leaves the file present but empty, which openssl
    # reads as unique_subject = yes.
    open(tls_dict["index_attr"], "w").close()

    watchdog.ca_supporting_files_check(
        tls_dict["index"], tls_dict["index_attr"], tls_dict["serial"], tls_dict["rand"]
    )

    with open(tls_dict["index_attr"], "r") as f:
        assert f.read() == "unique_subject = no"


# ---- The CA database must not grow across renewals ----


def _ca_database_snapshot(tls_dict):
    """Sorted sizes of everything openssl ca keeps under the mount directory.

    Keyed by size rather than name because the one archived certificate is named after its serial.
    """
    sizes = []
    for directory in (tls_dict["certs_dir"], tls_dict["database_dir"]):
        for name in os.listdir(directory):
            sizes.append(os.path.getsize(os.path.join(directory, name)))
    return sorted(sizes)


def _hex_serial(n):
    """Serial as openssl writes it: upper-case hex with an even number of digits."""
    serial = "%X" % n
    return serial if len(serial) % 2 == 0 else "0" + serial


def _renew(tmpdir, config, with_iam, mount_name=MOUNT_NAME):
    return watchdog.recreate_certificate(
        config,
        mount_name,
        COMMON_NAME,
        FS_ID,
        CREDENTIALS_SOURCE if with_iam else None,
        AP_ID,
        REGION,
        SERVICE,
        base_path=str(tmpdir),
    )


def _certificate_serial(certificate):
    output = subprocess.check_output(
        ["openssl", "x509", "-in", certificate, "-noout", "-serial"]
    )
    return output.decode().strip().split("=")[1]


@pytest.mark.parametrize("with_iam", [False, True])
def test_recreate_certificate_does_not_accumulate_ca_files(mocker, tmpdir, with_iam):
    mocker.patch("watchdog.get_utc_now", return_value=FIXED_DT)
    config = _get_config()
    pk_path = _get_mock_private_key_path(mocker, tmpdir)
    tls_dict = watchdog.tls_paths_dictionary(MOUNT_NAME, str(tmpdir))
    _create_certificate_and_state(
        tls_dict,
        str(tmpdir),
        pk_path,
        FIXED_DT.strftime(DT_PATTERN),
        security_credentials=CREDENTIALS if with_iam else None,
        credentials_source=CREDENTIALS_SOURCE if with_iam else None,
        ap_id=AP_ID,
    )
    certificate = os.path.join(tls_dict["mount_dir"], "certificate.pem")

    creation_time, _ = _renew(tmpdir, config, with_iam)
    assert creation_time == FIXED_DT.strftime(DT_PATTERN)
    after_first_renewal = _ca_database_snapshot(tls_dict)

    renewals = 50
    for _ in range(renewals - 1):
        creation_time, _ = _renew(tmpdir, config, with_iam)
        assert creation_time == FIXED_DT.strftime(DT_PATTERN)

    after_last_renewal = _ca_database_snapshot(tls_dict)
    # Same file set, same sizes: nothing from earlier renewals is left behind.
    assert after_last_renewal == after_first_renewal
    assert os.listdir(tls_dict["certs_dir"]) == [_hex_serial(renewals) + ".pem"]
    # openssl rotates .old backups during the run that follows the prune, so they exist but hold
    # only the pruned state: the backed-up index is empty.
    assert os.path.getsize(tls_dict["index"] + ".old") == 0
    with open(tls_dict["index"]) as f:
        assert len(f.readlines()) == 1
    # Serial numbers keep increasing: mount-time cert was 00, renewals 01..renewals.
    with open(tls_dict["serial"]) as f:
        assert f.read().strip() == _hex_serial(renewals + 1)
    assert _certificate_serial(certificate) == _hex_serial(renewals)
    assert not os.path.exists(certificate + ".new")


def test_recreate_certificate_cleans_up_archive_left_by_older_versions(
    mocker, tmpdir, caplog
):
    caplog.set_level(logging.DEBUG)
    mocker.patch("watchdog.get_utc_now", return_value=FIXED_DT)
    config = _get_config()
    pk_path = _get_mock_private_key_path(mocker, tmpdir)
    tls_dict = watchdog.tls_paths_dictionary(MOUNT_NAME, str(tmpdir))
    _create_certificate_and_state(
        tls_dict, str(tmpdir), pk_path, FIXED_DT.strftime(DT_PATTERN), ap_id=AP_ID
    )
    # Simulate a host upgraded after a long time with the old code: hundreds of archived
    # certificates, a long index.txt, and the .old backups openssl rotates.
    archived = 300
    for serial in range(archived):
        with open(
            os.path.join(tls_dict["certs_dir"], _hex_serial(serial) + ".pem"), "w"
        ) as f:
            f.write("archived certificate %d\n" % serial)
    with open(tls_dict["index"], "w") as f:
        f.writelines(
            "V\t000101030000Z\t\t%s\tunknown\t/CN=x\n" % _hex_serial(s)
            for s in range(archived)
        )
    for path in (tls_dict["index"], tls_dict["index_attr"], tls_dict["serial"]):
        with open(path + ".old", "w") as f:
            f.write("old")
    with open(tls_dict["serial"], "w") as f:
        f.write(_hex_serial(archived) + "\n")

    creation_time, _ = _renew(tmpdir, config, with_iam=False)

    assert creation_time == FIXED_DT.strftime(DT_PATTERN)
    assert os.listdir(tls_dict["certs_dir"]) == [_hex_serial(archived) + ".pem"]
    # openssl rotates .old backups during the run that follows the prune, so they exist but hold
    # only the pruned state: the backed-up index is empty.
    assert os.path.getsize(tls_dict["index"] + ".old") == 0
    with open(tls_dict["index"]) as f:
        assert len(f.readlines()) == 1
    with open(tls_dict["serial"]) as f:
        assert f.read().strip() == _hex_serial(archived + 1)
    assert "Removed %d archived certificate(s)" % archived in caplog.text


def test_recreate_certificate_renews_when_pruning_fails(mocker, tmpdir, caplog):
    caplog.set_level(logging.WARNING)
    mocker.patch("watchdog.get_utc_now", return_value=FIXED_DT)
    config = _get_config()
    pk_path = _get_mock_private_key_path(mocker, tmpdir)
    tls_dict = watchdog.tls_paths_dictionary(MOUNT_NAME, str(tmpdir))
    _create_certificate_and_state(
        tls_dict, str(tmpdir), pk_path, FIXED_DT.strftime(DT_PATTERN), ap_id=AP_ID
    )
    real_remove = os.remove

    def remove_unless_archived(path):
        if os.path.dirname(path) == tls_dict["certs_dir"]:
            raise PermissionError(errno.EACCES, "denied", path)
        real_remove(path)

    mocker.patch("os.remove", side_effect=remove_unless_archived)

    creation_time, _ = _renew(tmpdir, config, with_iam=False)

    assert creation_time == FIXED_DT.strftime(DT_PATTERN)
    assert "Could not prune the CA database" in caplog.text
    assert (
        _certificate_serial(os.path.join(tls_dict["mount_dir"], "certificate.pem"))
        == "01"
    )


def _fail_openssl_ca(mocker, output_bytes=None):
    """Make `openssl ca` fail while every other openssl command keeps working.

    output_bytes=None: openssl exits non-zero (subprocess_call returns None) without writing.
    output_bytes=b"": openssl reports success but leaves an empty output file.
    """
    real_subprocess_call = watchdog.subprocess_call

    def fake(cmd, error_message):
        if cmd[:2] != ["openssl", "ca"]:
            return real_subprocess_call(cmd, error_message)
        if output_bytes is None:
            return None
        with open(cmd[-1], "wb") as f:
            f.write(output_bytes)
        return b"", b""

    return mocker.patch("watchdog.subprocess_call", side_effect=fake)


@pytest.mark.parametrize(
    "output_bytes", [None, b""], ids=["nonzero_exit", "empty_output"]
)
def test_recreate_certificate_keeps_current_certificate_when_openssl_fails(
    mocker, tmpdir, caplog, output_bytes
):
    caplog.set_level(logging.ERROR)
    mocker.patch("watchdog.get_utc_now", return_value=FIXED_DT)
    config = _get_config()
    pk_path = _get_mock_private_key_path(mocker, tmpdir)
    tls_dict = watchdog.tls_paths_dictionary(MOUNT_NAME, str(tmpdir))
    _create_certificate_and_state(
        tls_dict, str(tmpdir), pk_path, FIXED_DT.strftime(DT_PATTERN), ap_id=AP_ID
    )
    certificate = os.path.join(tls_dict["mount_dir"], "certificate.pem")
    with open(certificate, "rb") as f:
        current_certificate = f.read()
    _fail_openssl_ca(mocker, output_bytes)

    assert _renew(tmpdir, config, with_iam=False) == (None, None)

    with open(certificate, "rb") as f:
        assert f.read() == current_certificate
    assert not os.path.exists(certificate + ".new")
    assert "keeping the current one" in caplog.text


def test_recreate_certificate_keeps_current_certificate_when_rename_fails(
    mocker, tmpdir, caplog
):
    caplog.set_level(logging.ERROR)
    mocker.patch("watchdog.get_utc_now", return_value=FIXED_DT)
    config = _get_config()
    pk_path = _get_mock_private_key_path(mocker, tmpdir)
    tls_dict = watchdog.tls_paths_dictionary(MOUNT_NAME, str(tmpdir))
    _create_certificate_and_state(
        tls_dict, str(tmpdir), pk_path, FIXED_DT.strftime(DT_PATTERN), ap_id=AP_ID
    )
    certificate = os.path.join(tls_dict["mount_dir"], "certificate.pem")
    with open(certificate, "rb") as f:
        current_certificate = f.read()
    mocker.patch("os.rename", side_effect=PermissionError(errno.EACCES, "denied"))

    assert _renew(tmpdir, config, with_iam=False) == (None, None)

    with open(certificate, "rb") as f:
        assert f.read() == current_certificate
    assert not os.path.exists(certificate + ".new")
    assert "Cannot replace" in caplog.text


def test_prune_ca_database_only_removes_pem_files(tmpdir):
    config = _get_config()
    tls_dict = watchdog.tls_paths_dictionary(MOUNT_NAME, str(tmpdir))
    watchdog.ca_dirs_check(config, tls_dict["database_dir"], tls_dict["certs_dir"])
    watchdog.ca_supporting_files_check(
        tls_dict["index"], tls_dict["index_attr"], tls_dict["serial"], tls_dict["rand"]
    )
    for name in ("00.pem", "01.pem", "notes.txt"):
        open(os.path.join(tls_dict["certs_dir"], name), "w").close()

    watchdog.prune_ca_database(tls_dict)

    assert os.listdir(tls_dict["certs_dir"]) == ["notes.txt"]


def test_check_certificate_leaves_state_alone_when_renewal_fails(mocker, tmpdir):
    mocker.patch("watchdog.get_utc_now", return_value=FIXED_DT)
    config = _get_config()
    pk_path = _get_mock_private_key_path(mocker, tmpdir)
    two_hours_back = (FIXED_DT - timedelta(hours=2)).strftime(DT_PATTERN)
    tls_dict = watchdog.tls_paths_dictionary(MOUNT_NAME, str(tmpdir))
    state = _create_certificate_and_state(
        tls_dict, str(tmpdir), pk_path, two_hours_back, ap_id=AP_ID
    )
    _fail_openssl_ca(mocker)
    sighup = mocker.patch("watchdog.send_signal_to_running_stunnel_process_group")

    watchdog.check_certificate(
        config, state, str(tmpdir), STATE_FILE, SERVICE, base_path=str(tmpdir)
    )

    with open(os.path.join(str(tmpdir), STATE_FILE), "r") as f:
        assert json.load(f)["certificateCreationTime"] == two_hours_back
    assert sighup.call_count == 0


def test_create_ca_conf_with_awsprofile_no_credentials_found(mocker, caplog, tmpdir):
    config = _get_config()
    mocker.patch("watchdog.get_aws_security_credentials", return_value=None)
    watchdog.create_ca_conf(
        config,
        None,
        None,
        str(tmpdir),
        None,
        None,
        None,
        None,
        CREDENTIALS_SOURCE,
        None,
        None,
    )
    assert (
        "Failed to retrieve AWS security credentials using lookup method: %s"
        % CREDENTIALS_SOURCE
        in [rec.message for rec in caplog.records][0]
    )


def test_create_ca_conf_without_client_info(mocker, tmpdir):
    current_time = file_utils.get_utc_now()
    tls_dict, full_config_body = _create_ca_conf_helper(
        mocker, tmpdir, current_time, iam=True, ap=True, client_info=False
    )

    ca_extension_body = (
        "[ v3_ca ]\n"
        "subjectKeyIdentifier = hash\n"
        "1.3.6.1.4.1.4843.7.1 = ASN1:UTF8String:%s\n"
        "1.3.6.1.4.1.4843.7.2 = ASN1:SEQUENCE:efs_client_auth\n"
        "1.3.6.1.4.1.4843.7.3 = ASN1:UTF8String:%s"
    ) % (AP_ID, FS_ID)
    efs_client_auth_body = watchdog.efs_client_auth_builder(
        tls_dict["public_key"],
        CREDENTIALS["AccessKeyId"],
        CREDENTIALS["SecretAccessKey"],
        current_time,
        REGION,
        FS_ID,
        SERVICE,
        CREDENTIALS["Token"],
    )
    efs_client_info_body = ""
    matching_config_body = watchdog.CA_CONFIG_BODY % (
        tls_dict["mount_dir"],
        tls_dict["private_key"],
        COMMON_NAME,
        ca_extension_body,
        efs_client_auth_body,
        efs_client_info_body,
    )

    assert full_config_body == matching_config_body


def test_create_ca_conf_with_all(mocker, tmpdir):
    current_time = file_utils.get_utc_now()
    tls_dict, full_config_body = _create_ca_conf_helper(
        mocker, tmpdir, current_time, iam=True, ap=True, client_info=True
    )

    ca_extension_body = (
        "[ v3_ca ]\n"
        "subjectKeyIdentifier = hash\n"
        "1.3.6.1.4.1.4843.7.1 = ASN1:UTF8String:%s\n"
        "1.3.6.1.4.1.4843.7.2 = ASN1:SEQUENCE:efs_client_auth\n"
        "1.3.6.1.4.1.4843.7.3 = ASN1:UTF8String:%s\n"
        "1.3.6.1.4.1.4843.7.4 = ASN1:SEQUENCE:efs_client_info"
    ) % (AP_ID, FS_ID)
    efs_client_auth_body = watchdog.efs_client_auth_builder(
        tls_dict["public_key"],
        CREDENTIALS["AccessKeyId"],
        CREDENTIALS["SecretAccessKey"],
        current_time,
        REGION,
        FS_ID,
        SERVICE,
        CREDENTIALS["Token"],
    )
    efs_client_info_body = watchdog.efs_client_info_builder(CLIENT_INFO)
    matching_config_body = watchdog.CA_CONFIG_BODY % (
        tls_dict["mount_dir"],
        tls_dict["private_key"],
        COMMON_NAME,
        ca_extension_body,
        efs_client_auth_body,
        efs_client_info_body,
    )

    assert full_config_body == matching_config_body


def test_create_ca_conf_with_iam_no_accesspoint(mocker, tmpdir):
    current_time = file_utils.get_utc_now()
    tls_dict, full_config_body = _create_ca_conf_helper(
        mocker, tmpdir, current_time, iam=True, ap=False, client_info=True
    )

    ca_extension_body = (
        "[ v3_ca ]\n"
        "subjectKeyIdentifier = hash\n"
        "1.3.6.1.4.1.4843.7.2 = ASN1:SEQUENCE:efs_client_auth\n"
        "1.3.6.1.4.1.4843.7.3 = ASN1:UTF8String:%s\n"
        "1.3.6.1.4.1.4843.7.4 = ASN1:SEQUENCE:efs_client_info"
    ) % (FS_ID)
    efs_client_auth_body = watchdog.efs_client_auth_builder(
        tls_dict["public_key"],
        CREDENTIALS["AccessKeyId"],
        CREDENTIALS["SecretAccessKey"],
        current_time,
        REGION,
        FS_ID,
        SERVICE,
        CREDENTIALS["Token"],
    )
    efs_client_info_body = watchdog.efs_client_info_builder(CLIENT_INFO)
    matching_config_body = watchdog.CA_CONFIG_BODY % (
        tls_dict["mount_dir"],
        tls_dict["private_key"],
        COMMON_NAME,
        ca_extension_body,
        efs_client_auth_body,
        efs_client_info_body,
    )

    assert full_config_body == matching_config_body


def test_create_ca_conf_with_accesspoint_no_iam(mocker, tmpdir):
    current_time = file_utils.get_utc_now()
    tls_dict, full_config_body = _create_ca_conf_helper(
        mocker, tmpdir, current_time, iam=False, ap=True, client_info=True
    )

    ca_extension_body = (
        "[ v3_ca ]\n"
        "subjectKeyIdentifier = hash\n"
        "1.3.6.1.4.1.4843.7.1 = ASN1:UTF8String:%s\n"
        "1.3.6.1.4.1.4843.7.3 = ASN1:UTF8String:%s\n"
        "1.3.6.1.4.1.4843.7.4 = ASN1:SEQUENCE:efs_client_info"
    ) % (AP_ID, FS_ID)
    efs_client_auth_body = ""
    efs_client_info_body = watchdog.efs_client_info_builder(CLIENT_INFO)
    matching_config_body = watchdog.CA_CONFIG_BODY % (
        tls_dict["mount_dir"],
        tls_dict["private_key"],
        COMMON_NAME,
        ca_extension_body,
        efs_client_auth_body,
        efs_client_info_body,
    )

    assert full_config_body == matching_config_body


def test_check_and_create_private_key_key_was_empty(mocker, tmpdir):
    pk_path = _get_mock_private_key_path(mocker, tmpdir)
    with open(pk_path, "w") as pk_file:
        pass

    state_file_dir = str(tmpdir)
    watchdog.check_and_create_private_key(state_file_dir)
    assert os.path.getsize(pk_path) > 0


def test_check_and_create_private_key_key_already_exists(mocker, tmpdir):
    pk_path = _get_mock_private_key_path(mocker, tmpdir)
    with open(pk_path, "w") as pk_file:
        pk_file.write("private key file contents")

    call_mock = mocker.patch("watchdog.subprocess_call")

    state_file_dir = str(tmpdir)
    watchdog.check_and_create_private_key(state_file_dir)
    assert call_mock.call_count == 0


# ---- Credential-expiration-driven certificate refresh ----

EXPIRATION_FORMAT = watchdog.CREDENTIALS_EXPIRATION_DATETIME_FORMAT
MARGIN = timedelta(minutes=watchdog.CERT_EXPIRATION_SAFETY_MARGIN_MIN)


def test_parse_credentials_expiration_valid():
    parsed = watchdog.parse_credentials_expiration(FIXED_DT.strftime(EXPIRATION_FORMAT))
    assert parsed == FIXED_DT


def test_parse_credentials_expiration_real_imds_value():
    # Exact whole-second ISO-8601 shape a real IMDS credential returns.
    assert watchdog.parse_credentials_expiration("2026-08-06T00:38:37Z") == datetime(
        2026, 8, 6, 0, 38, 37, tzinfo=timezone.utc
    )


def test_parse_credentials_expiration_absent():
    assert watchdog.parse_credentials_expiration(None) is None
    assert watchdog.parse_credentials_expiration("") is None


def test_parse_credentials_expiration_malformed(caplog):
    # Values are validated before being persisted, so a malformed value reaching the parser
    # (absent, or an externally corrupted state file) returns None silently and the caller falls
    # back to the fixed interval; the warning lives at the persist sites, not here.
    caplog.set_level(logging.WARNING)
    assert watchdog.parse_credentials_expiration("not-a-timestamp") is None
    assert caplog.text == ""


def test_refresh_deadline_no_expiration_uses_fixed_interval():
    deadline = watchdog.get_certificate_refresh_deadline(FIXED_DT, 60 * 60, None)
    assert deadline == FIXED_DT + timedelta(minutes=60)


def test_refresh_deadline_far_expiration_uses_fixed_interval():
    far_expiration = FIXED_DT + timedelta(hours=6)
    deadline = watchdog.get_certificate_refresh_deadline(
        FIXED_DT, 60 * 60, far_expiration
    )
    assert deadline == FIXED_DT + timedelta(minutes=60)


def test_refresh_deadline_near_expiration_refreshes_before_expiry():
    near_expiration = FIXED_DT + timedelta(minutes=15)
    deadline = watchdog.get_certificate_refresh_deadline(
        FIXED_DT, 60 * 60, near_expiration
    )
    assert deadline == near_expiration - MARGIN


def test_refresh_deadline_already_expired_token_is_in_the_past():
    past_expiration = FIXED_DT - timedelta(minutes=13)
    deadline = watchdog.get_certificate_refresh_deadline(
        FIXED_DT, 60 * 60, past_expiration
    )
    assert deadline == past_expiration - MARGIN


def test_refresh_deadline_capped_at_cert_ttl():
    # A renewal interval longer than the cert's own NOT_AFTER_HOURS lifetime would push the refresh
    # past the cert's expiry; it is capped at NOT_AFTER - margin.
    deadline = watchdog.get_certificate_refresh_deadline(
        FIXED_DT, 4 * 60 * 60, None  # 4h interval exceeds the 3h cert TTL
    )
    assert deadline == FIXED_DT + timedelta(hours=watchdog.NOT_AFTER_HOURS) - MARGIN


def test_refresh_deadline_cert_ttl_cap_beats_far_expiration():
    far_expiration = FIXED_DT + timedelta(hours=6)
    deadline = watchdog.get_certificate_refresh_deadline(
        FIXED_DT, 4 * 60 * 60, far_expiration
    )
    assert deadline == FIXED_DT + timedelta(hours=watchdog.NOT_AFTER_HOURS) - MARGIN


def test_check_certificate_refreshes_when_token_near_expiry(mocker, tmpdir, caplog):
    # Cert created 20 min ago (well within the 60-min fixed interval, so fixed-interval mode would
    # NOT refresh), but the embedded token expires in 3 min => inside the 5-min safety margin,
    # so the refresh deadline is already past and the cert must be refreshed now.
    caplog.set_level(logging.DEBUG)
    mocker.patch("watchdog.get_utc_now", return_value=FIXED_DT)
    config = _get_config()
    pk_path = _get_mock_private_key_path(mocker, tmpdir)
    created = (FIXED_DT - timedelta(minutes=20)).strftime(DT_PATTERN)
    tls_dict = watchdog.tls_paths_dictionary(MOUNT_NAME, str(tmpdir))
    state = _create_certificate_and_state(
        tls_dict,
        str(tmpdir),
        pk_path,
        created,
        security_credentials=CREDENTIALS,
        credentials_source=CREDENTIALS_SOURCE,
        ap_id=AP_ID,
    )
    state["certificateExpirationTime"] = (FIXED_DT + timedelta(minutes=3)).strftime(
        EXPIRATION_FORMAT
    )

    fresh_expiration = (FIXED_DT + timedelta(hours=1)).strftime(EXPIRATION_FORMAT)
    fresh_credentials = dict(CREDENTIALS, Expiration=fresh_expiration)
    mocker.patch(
        "watchdog.get_aws_security_credentials", return_value=fresh_credentials
    )

    watchdog.check_certificate(
        config, state, str(tmpdir), STATE_FILE, SERVICE, base_path=str(tmpdir)
    )

    with open(os.path.join(str(tmpdir), STATE_FILE), "r") as state_json:
        state = json.load(state_json)

    assert datetime.strptime(
        state["certificateCreationTime"], DT_PATTERN
    ) > datetime.strptime(created, DT_PATTERN)
    assert state["certificateExpirationTime"] == fresh_expiration
    assert "early: scheduled deadline" in caplog.text


@pytest.mark.parametrize(
    argnames="recorded_choice",
    argvalues=[
        True,
        False,
        None,
    ],
)
def test_check_certificate_refreshes_through_the_mounts_sts_endpoint(
    mocker,
    tmpdir,
    recorded_choice: Optional[bool],
) -> None:
    # The FIPS choice the mount helper recorded in the state file (None: no record)
    # reaches the credential refresh, which picks the STS endpoint from it.
    mocker.patch(
        target="watchdog.get_utc_now",
        return_value=FIXED_DT,
    )
    pk_path: str = _get_mock_private_key_path(
        mocker=mocker,
        tmpdir=tmpdir,
    )
    created: str = (FIXED_DT - timedelta(hours=2)).strftime(DT_PATTERN)
    tls_dict: dict[str, str] = watchdog.tls_paths_dictionary(
        mount_name=MOUNT_NAME,
        base_path=str(tmpdir),
    )
    state: dict[str, object] = _create_certificate_and_state(
        tls_dict=tls_dict,
        temp_dir=str(tmpdir),
        pk_path=pk_path,
        timestamp=created,
        security_credentials=CREDENTIALS,
        credentials_source=CREDENTIALS_SOURCE,
        ap_id=AP_ID,
    )
    if recorded_choice is not None:
        state[watchdog.USE_FIPS_ENDPOINT_STATE_KEY] = recorded_choice
    credentials_mock = mocker.patch(
        target="watchdog.get_aws_security_credentials",
        return_value=CREDENTIALS,
    )

    watchdog.check_certificate(
        config=_get_config(),
        state=state,
        state_file_dir=str(tmpdir),
        state_file=STATE_FILE,
        service=SERVICE,
        base_path=str(tmpdir),
    )

    assert credentials_mock.call_args.kwargs["use_fips_endpoint"] is recorded_choice


def test_check_certificate_does_not_refresh_when_token_far_from_expiry(mocker, tmpdir):
    mocker.patch("watchdog.get_utc_now", return_value=FIXED_DT)
    config = _get_config()
    pk_path = _get_mock_private_key_path(mocker, tmpdir)
    created = (FIXED_DT - timedelta(minutes=20)).strftime(DT_PATTERN)
    tls_dict = watchdog.tls_paths_dictionary(MOUNT_NAME, str(tmpdir))
    state = _create_certificate_and_state(
        tls_dict, str(tmpdir), pk_path, created, ap_id=AP_ID
    )
    state["certificateExpirationTime"] = (FIXED_DT + timedelta(hours=6)).strftime(
        EXPIRATION_FORMAT
    )

    recreate_mock = mocker.patch("watchdog.recreate_certificate")

    watchdog.check_certificate(
        config, state, str(tmpdir), STATE_FILE, SERVICE, base_path=str(tmpdir)
    )

    recreate_mock.assert_not_called()


def test_check_certificate_clears_stale_expiration_when_none_returned(
    mocker, tmpdir, caplog
):
    caplog.set_level(logging.DEBUG)
    mocker.patch("watchdog.get_utc_now", return_value=FIXED_DT)
    config = _get_config()
    pk_path = _get_mock_private_key_path(mocker, tmpdir)
    created = (FIXED_DT - timedelta(minutes=90)).strftime(
        DT_PATTERN
    )  # past the interval
    tls_dict = watchdog.tls_paths_dictionary(MOUNT_NAME, str(tmpdir))
    state = _create_certificate_and_state(
        tls_dict,
        str(tmpdir),
        pk_path,
        created,
        security_credentials=CREDENTIALS,
        credentials_source=CREDENTIALS_SOURCE,
        ap_id=AP_ID,
    )
    state["certificateExpirationTime"] = (FIXED_DT + timedelta(minutes=5)).strftime(
        EXPIRATION_FORMAT
    )

    mocker.patch("watchdog.get_aws_security_credentials", return_value=CREDENTIALS)

    watchdog.check_certificate(
        config, state, str(tmpdir), STATE_FILE, SERVICE, base_path=str(tmpdir)
    )

    with open(os.path.join(str(tmpdir), STATE_FILE), "r") as state_json:
        state = json.load(state_json)

    assert "certificateExpirationTime" not in state
    assert "No expiration available for these credentials" in caplog.text


def _setup_ca_conf_dir(tmpdir):
    tls_dict = certificate_utils.tls_paths_dictionary(MOUNT_NAME, str(tmpdir))
    file_utils.create_required_directory({}, tls_dict["mount_dir"])
    with open(os.path.join(tls_dict["mount_dir"], "publicKey.pem"), "w") as f:
        f.write(PUBLIC_KEY_BODY)
    return tls_dict


def test_create_ca_conf_returns_credential_expiration(mocker, tmpdir):
    mocker.patch("watchdog.get_utc_now", return_value=FIXED_DT)
    expiration = (FIXED_DT + timedelta(hours=1)).strftime(EXPIRATION_FORMAT)
    mocker.patch(
        "watchdog.get_aws_security_credentials",
        return_value=dict(CREDENTIALS, Expiration=expiration),
    )
    tls_dict = _setup_ca_conf_dir(tmpdir)
    config_body, credentials_expiration = watchdog.create_ca_conf(
        _get_config(),
        os.path.join(tls_dict["mount_dir"], "config.conf"),
        COMMON_NAME,
        tls_dict["mount_dir"],
        os.path.join(tls_dict["mount_dir"], "privateKey.pem"),
        FIXED_DT,
        REGION,
        FS_ID,
        "dummy:lookup",
        SERVICE,
        AP_ID,
        CLIENT_INFO,
    )
    assert config_body
    assert credentials_expiration == expiration


def test_create_ca_conf_rejects_already_expired_credentials(mocker, tmpdir, caplog):
    caplog.set_level(logging.ERROR)
    mocker.patch("watchdog.get_utc_now", return_value=FIXED_DT)
    expired = (FIXED_DT - timedelta(minutes=1)).strftime(EXPIRATION_FORMAT)
    mocker.patch(
        "watchdog.get_aws_security_credentials",
        return_value=dict(CREDENTIALS, Expiration=expired),
    )
    tls_dict = _setup_ca_conf_dir(tmpdir)
    config_body, credentials_expiration = watchdog.create_ca_conf(
        _get_config(),
        os.path.join(tls_dict["mount_dir"], "config.conf"),
        COMMON_NAME,
        tls_dict["mount_dir"],
        os.path.join(tls_dict["mount_dir"], "privateKey.pem"),
        FIXED_DT,
        REGION,
        FS_ID,
        "dummy:lookup",
        SERVICE,
        AP_ID,
        CLIENT_INFO,
    )
    assert config_body is None
    assert credentials_expiration is None
    assert "already-expired credentials" in caplog.text


def test_create_ca_conf_drops_malformed_expiration(mocker, tmpdir, caplog):
    # A present-but-unparseable expiration does not block minting; it is dropped (returned as None)
    # with a warning so the caller schedules on the fixed interval instead.
    caplog.set_level(logging.WARNING)
    mocker.patch("watchdog.get_utc_now", return_value=FIXED_DT)
    mocker.patch(
        "watchdog.get_aws_security_credentials",
        return_value=dict(CREDENTIALS, Expiration="1786127616"),  # epoch, not ISO-8601
    )
    tls_dict = _setup_ca_conf_dir(tmpdir)
    config_body, credentials_expiration = watchdog.create_ca_conf(
        _get_config(),
        os.path.join(tls_dict["mount_dir"], "config.conf"),
        COMMON_NAME,
        tls_dict["mount_dir"],
        os.path.join(tls_dict["mount_dir"], "privateKey.pem"),
        FIXED_DT,
        REGION,
        FS_ID,
        "dummy:lookup",
        SERVICE,
        AP_ID,
        CLIENT_INFO,
    )
    assert config_body
    assert credentials_expiration is None
    assert "is not valid ISO-8601" in caplog.text


# The state directory name comes from the mountpoint, so it can contain whitespace, a word that
# starts with '-', or shell syntax. Each must reach openssl as part of a single path argument.
UNSAFE_MOUNT_NAMES = [
    "fs-deadbeef.mnt.my data.12345",
    "fs-deadbeef.mnt.x -help y.12345",
    "fs-deadbeef.mnt.x -engine y.12345",
]


@pytest.mark.parametrize("mount_name", UNSAFE_MOUNT_NAMES)
@pytest.mark.parametrize("with_iam", [False, True])
def test_recreate_certificate_with_unsafe_mount_name(
    mocker, tmpdir, mount_name, with_iam
):
    mocker.patch("watchdog.get_utc_now", return_value=FIXED_DT)
    config = _get_config()
    pk_path = _get_mock_private_key_path(mocker, tmpdir)
    tls_dict = watchdog.tls_paths_dictionary(mount_name, str(tmpdir))
    _create_certificate_and_state(
        tls_dict,
        str(tmpdir),
        pk_path,
        FIXED_DT.strftime(DT_PATTERN),
        security_credentials=CREDENTIALS if with_iam else None,
        credentials_source=CREDENTIALS_SOURCE if with_iam else None,
        ap_id=AP_ID,
        mount_name=mount_name,
    )
    certificate = os.path.join(tls_dict["mount_dir"], "certificate.pem")
    serial_before = _certificate_serial(certificate)

    creation_time, _ = _renew(tmpdir, config, with_iam, mount_name=mount_name)

    assert creation_time == FIXED_DT.strftime(DT_PATTERN)
    assert _certificate_serial(certificate) != serial_before
    assert not os.path.exists(certificate + ".new")
    # Nothing outside the mount's directory was written, so no word of the name ran as a command
    # or was taken as a separate path.
    assert sorted(os.listdir(str(tmpdir))) == sorted(
        ["privateKey.pem", STATE_FILE, mount_name]
    )


def test_subprocess_call_passes_argument_list_unchanged(mocker):
    process = MagicMock()
    process.communicate.return_value = (b"out", b"")
    process.poll.return_value = 0
    popen = mocker.patch("watchdog.popen_with_spawn_deadline", return_value=process)
    cmd = ["openssl", "rsa", "-in", "/var/run/efs/a b -help/key.pem"]

    assert (b"out", b"") == watchdog.subprocess_call(cmd, "Failed")
    assert cmd == popen.call_args[0][0]


def test_format_command_quotes_each_argument():
    assert "openssl rsa -in '/var/run/efs/a b/key.pem'" == watchdog.format_command(
        ["openssl", "rsa", "-in", "/var/run/efs/a b/key.pem"]
    )


P384_PUBLIC_KEY_BODY = (
    "-----BEGIN PUBLIC KEY-----\n"
    "MHYwEAYHKoZIzj0CAQYFK4EEACIDYgAEfMTqogQJ0qOIL2cGlVgdHxzh9XYPVNru\n"
    "aMphecbTDORK/ijafaDjB/MFO0fQHS/UCvK0DoICTaJc8psAJVetzItOrdhT0DGN\n"
    "gMyIohqCdcnOUbr9z9UszHCH8tHoJWre\n"
    "-----END PUBLIC KEY-----"
)
P384_SPKI_HEADER_LEN = 23  # SubjectPublicKeyInfo header, then the 97-byte EC point


def _public_key_pem(path, is_certificate=False):
    if is_certificate:
        cmd = ["openssl", "x509", "-in", path, "-noout", "-pubkey"]
    else:
        cmd = ["openssl", "pkey", "-in", path, "-pubout"]
    return subprocess.check_output(cmd)


def test_get_public_key_sha1_p384(tmpdir):
    # Short-form DER length for the BIT STRING; see the matching mount-side test.
    fake_public_key_path = os.path.join(str(tmpdir), "fake_p384_public_key.pem")
    tmpdir.join("fake_p384_public_key.pem").write(P384_PUBLIC_KEY_BODY)

    assert (
        watchdog.get_public_key_sha1(fake_public_key_path)
        == "85755edc59190718d70f46ab8a31b960621a2876"
    )


def test_watchdog_key_types_match_mount_helper():
    # The watchdog keeps its own copy of the key types; both must name and create keys the same way.
    assert watchdog.CLIENT_KEY_GENPKEY_ARGS == constants.CLIENT_KEY_GENPKEY_ARGS
    assert watchdog.DEFAULT_CLIENT_KEY_TYPE == constants.DEFAULT_CLIENT_KEY_TYPE


def test_get_key_type_for_path(mocker, tmpdir, caplog):
    pk_path = _get_mock_private_key_path(mocker, tmpdir)
    p384_path = os.path.join(str(tmpdir), "privateKey-p384.pem")

    assert watchdog.get_key_type_for_path(pk_path) == "rsa3072"
    assert watchdog.get_key_type_for_path(p384_path) == "p384"
    assert watchdog.get_key_type_for_path(None) == "rsa3072"
    assert "Unknown private key" not in caplog.text

    assert watchdog.get_key_type_for_path("/tmp/elsewhere.pem") == "rsa3072"
    assert "Unknown private key /tmp/elsewhere.pem" in caplog.text


@pytest.mark.parametrize("with_iam", [False, True])
def test_refresh_certificate_uses_the_mounts_p384_key(mocker, tmpdir, with_iam):
    # The tunnel loads the key named in the state file, so the renewed certificate must carry that key, not the
    # shared RSA key. Otherwise the next TLS handshake fails (key mismatch) or EFS rejects the signature.
    mocker.patch("watchdog.get_utc_now", return_value=FIXED_DT)
    config = _get_config()
    pk_path = _get_mock_private_key_path(mocker, tmpdir)
    p384_path = os.path.join(str(tmpdir), "privateKey-p384.pem")
    tls_dict = watchdog.tls_paths_dictionary(MOUNT_NAME, str(tmpdir))
    certificate = os.path.join(tls_dict["mount_dir"], "certificate.pem")
    four_hours_back = (FIXED_DT - timedelta(hours=4)).strftime(DT_PATTERN)

    certificate_utils.create_certificate(
        config,
        MOUNT_NAME,
        COMMON_NAME,
        REGION,
        FS_ID,
        CREDENTIALS if with_iam else None,
        AP_ID,
        None,
        base_path=str(tmpdir),
        key_type="p384",
    )
    state = {
        "pid": PID,
        "commonName": COMMON_NAME,
        "certificate": certificate,
        "certificateCreationTime": four_hours_back,
        "mountStateDir": MOUNT_NAME,
        "region": REGION,
        "fsId": FS_ID,
        "privateKey": p384_path,
        "accessPoint": AP_ID,
    }
    if with_iam:
        state["awsCredentialsMethod"] = CREDENTIALS_SOURCE
    with open(os.path.join(str(tmpdir), STATE_FILE), "w+") as f:
        f.write(json.dumps(state))
    os.remove(certificate)

    watchdog.check_certificate(
        config, state, str(tmpdir), STATE_FILE, SERVICE, base_path=str(tmpdir)
    )

    assert state["certificateCreationTime"] != four_hours_back
    assert _public_key_pem(certificate, is_certificate=True) == _public_key_pem(
        p384_path
    )
    assert not os.path.exists(pk_path)
    if with_iam:
        public_key = os.path.join(tls_dict["mount_dir"], "publicKey.pem")
        der = subprocess.check_output(
            ["openssl", "pkey", "-pubin", "-in", public_key, "-outform", "DER"]
        )
        expected = hashlib.sha1(der[P384_SPKI_HEADER_LEN:]).hexdigest()
        assert watchdog.get_public_key_sha1(public_key) == expected
        with open(os.path.join(tls_dict["mount_dir"], "config.conf")) as f:
            assert "private_key = %s\n" % p384_path in f.read()


def test_refresh_certificate_keeps_rsa_key_when_p384_key_exists(mocker, tmpdir):
    # A mount made with the RSA key keeps it after client_key_type changes and another key type is created.
    mocker.patch("watchdog.get_utc_now", return_value=FIXED_DT)
    config = _get_config()
    pk_path = _get_mock_private_key_path(mocker, tmpdir)
    tls_dict = watchdog.tls_paths_dictionary(MOUNT_NAME, str(tmpdir))
    four_hours_back = (FIXED_DT - timedelta(hours=4)).strftime(DT_PATTERN)
    state = _create_certificate_and_state(
        tls_dict, str(tmpdir), pk_path, four_hours_back, ap_id=AP_ID, remove_cert=True
    )
    watchdog.check_and_create_private_key(str(tmpdir), "p384")

    watchdog.check_certificate(
        config, state, str(tmpdir), STATE_FILE, SERVICE, base_path=str(tmpdir)
    )

    certificate = os.path.join(tls_dict["mount_dir"], "certificate.pem")
    assert _public_key_pem(certificate, is_certificate=True) == _public_key_pem(pk_path)
