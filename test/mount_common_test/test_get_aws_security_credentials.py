# Copyright 2017-2018 Amazon.com, Inc. and its affiliates. All Rights Reserved.
#
# Licensed under the MIT License. See the LICENSE accompanying this file
# for the specific language governing permissions and limitations under
# the License.
import json
import logging
import os
import socket
from typing import NamedTuple
from unittest.mock import MagicMock

try:
    from urllib.parse import parse_qs, urlparse
except ImportError:
    from urlparse import parse_qs, urlparse

import pytest
from pytest_mock import MockFixture

import efs_utils_common
import efs_utils_common.aws_credentials as aws_credentials
import efs_utils_common.constants as constants
import efs_utils_common.context as context

from .. import utils

try:
    import ConfigParser
except ImportError:
    from configparser import ConfigParser

try:
    from urllib2 import HTTPError
except ImportError:
    from urllib.error import HTTPError

ACCESS_KEY_ID_KEY = "aws_access_key_id"
SECRET_ACCESS_KEY_KEY = "aws_secret_access_key"
SESSION_TOKEN_KEY = "aws_session_token"
ACCESS_KEY_ID_VAL = "FAKE_AWS_ACCESS_KEY_ID"
SECRET_ACCESS_KEY_VAL = "FAKE_AWS_SECRET_ACCESS_KEY"
SESSION_TOKEN_VAL = "FAKE_SESSION_TOKEN"
WRONG_ACCESS_KEY_ID_VAL = "WRONG_AWS_ACCESS_KEY_ID"
WRONG_SECRET_ACCESS_KEY_VAL = "WRONG_AWS_SECRET_ACCESS_KEY"
WRONG_SESSION_TOKEN_VAL = "WRONG_SESSION_TOKEN"

AWS_CONFIG_FILE = "fake_aws_config"
DEFAULT_PROFILE = "DEFAULT"
AWSPROFILE = "test_profile"
AWSCREDSURI = "/v2/credentials/{uuid}"

WEB_IDENTITY_ROLE_ARN = "FAKE_ROLE_ARN"
WEB_IDENTITY_TOKEN_FILE = "WEB_IDENTITY_TOKEN_FILE"

AWS_CONTAINER_CREDS_FULL_URI_ENV = "AWS_CONTAINER_CREDENTIALS_FULL_URI"
AWS_CONTAINER_AUTH_TOKEN_FILE_ENV = "AWS_CONTAINER_AUTHORIZATION_TOKEN_FILE"
POD_IDENTITY_CREDS_URI = "http://169.254.170.23/v1/credentials"
POD_IDENTITY_TOKEN_FILE = (
    "/var/run/secrets/pods.eks.amazonaws.com/serviceaccount/eks-pod-identity-token"
)


class MockHeaders(object):
    def __init__(self, content_charset=None):
        self.content_charset = content_charset

    def get_content_charset(self):
        return self.content_charset


class MockUrlLibResponse(object):
    def __init__(self, code=200, data={}, headers=MockHeaders()):
        self.code = code
        self.data = data
        self.headers = headers

    def getcode(self):
        return self.code

    def read(self):
        return self.data


@pytest.fixture(autouse=True)
def setup(mocker):
    mocker.patch("os.path.expanduser")
    # Initialize the shared MountContext this suite relies on (config file path /
    # mount type), rather than depending on state leaked from an earlier test.
    mount_context = context.MountContext()
    mount_context.reset()
    mount_context.mount_type = constants.MOUNT_TYPE_EFS
    mount_context.config_file_path = constants.CONFIG_FILE
    yield
    mount_context.reset()


@pytest.fixture(autouse=True)
def unset_fips_endpoint_env(monkeypatch: pytest.MonkeyPatch) -> None:
    # The STS endpoint depends on AWS_USE_FIPS_ENDPOINT, so a value set in the shell
    # running the tests would change the expected URLs.
    monkeypatch.delenv(
        name=constants.AWS_FIPS_ENDPOINT_CONFIG_ENV,
        raising=False,
    )


def get_fake_aws_config_file(tmpdir):
    return os.path.join(str(tmpdir), AWS_CONFIG_FILE)


def get_fake_config(add_test_profile=False):
    try:
        config = ConfigParser.SafeConfigParser()
    except AttributeError:
        config = ConfigParser()

    if add_test_profile:
        config.add_section(AWSPROFILE)

    return config


def get_fake_config_with_dns_suffix(dns_name_suffix):
    config = get_fake_config()
    config.add_section("mount")
    config.set("mount", "dns_name_suffix", dns_name_suffix)
    return config


def test_get_aws_security_credentials_config_or_creds_file_found_creds_found_without_token_with_awsprofile(
    mocker,
):
    config = get_fake_config()
    file_helper_resp = {
        "AccessKeyId": ACCESS_KEY_ID_VAL,
        "SecretAccessKey": SECRET_ACCESS_KEY_VAL,
        "Token": None,
    }

    mocker.patch.dict(os.environ, {})
    mocker.patch("os.path.exists", return_value=True)
    mocker.patch(
        "efs_utils_common.aws_credentials.credentials_file_helper",
        return_value=file_helper_resp,
    )

    credentials, credentials_source = aws_credentials.get_aws_security_credentials(
        config, True, "us-east-1", "test_profile"
    )

    assert credentials["AccessKeyId"] == ACCESS_KEY_ID_VAL
    assert credentials["SecretAccessKey"] == SECRET_ACCESS_KEY_VAL
    assert credentials["Token"] is None
    assert credentials_source == "credentials:test_profile"


def test_get_aws_security_credentials_config_or_creds_file_found_creds_found_with_token_with_awsprofile(
    mocker,
):
    config = get_fake_config()
    file_helper_resp = {
        "AccessKeyId": ACCESS_KEY_ID_VAL,
        "SecretAccessKey": SECRET_ACCESS_KEY_VAL,
        "Token": SESSION_TOKEN_VAL,
    }

    mocker.patch.dict(os.environ, {})
    mocker.patch("os.path.exists", return_value=True)
    mocker.patch(
        "efs_utils_common.aws_credentials.credentials_file_helper",
        return_value=file_helper_resp,
    )

    credentials, credentials_source = aws_credentials.get_aws_security_credentials(
        config, True, "us-east-1", "test_profile"
    )

    assert credentials["AccessKeyId"] == ACCESS_KEY_ID_VAL
    assert credentials["SecretAccessKey"] == SECRET_ACCESS_KEY_VAL
    assert credentials["Token"] is SESSION_TOKEN_VAL
    assert credentials_source == "credentials:test_profile"


def test_get_aws_security_credentials_do_not_use_iam():
    config = get_fake_config()
    credentials, credentials_source = aws_credentials.get_aws_security_credentials(
        config, False, "us-east-1", "test_profile"
    )

    assert not credentials
    assert not credentials_source


def test_get_aws_security_credentials_get_ecs_from_env_url(mocker):
    config = get_fake_config()
    mocker.patch.dict(os.environ, {})
    mocker.patch("os.path.exists", return_value=False)
    response = json.dumps(
        {
            "AccessKeyId": ACCESS_KEY_ID_VAL,
            "Expiration": "EXPIRATION_DATE",
            "RoleArn": "TASK_ROLE_ARN",
            "SecretAccessKey": SECRET_ACCESS_KEY_VAL,
            "Token": SESSION_TOKEN_VAL,
        }
    )
    mocker.patch.dict(
        os.environ, {"AWS_CONTAINER_CREDENTIALS_RELATIVE_URI": "fake_uri"}
    )

    mocker.patch(
        "efs_utils_common.metadata.urlopen",
        return_value=MockUrlLibResponse(data=response),
    )

    credentials, credentials_source = aws_credentials.get_aws_security_credentials(
        config, True, "us-east-1", None
    )

    assert credentials["AccessKeyId"] == ACCESS_KEY_ID_VAL
    assert credentials["SecretAccessKey"] == SECRET_ACCESS_KEY_VAL
    assert credentials["Token"] == SESSION_TOKEN_VAL
    assert credentials_source == "ecs:fake_uri"


def test_get_aws_security_credentials_get_ecs_from_option_url(mocker):
    config = get_fake_config()
    response = json.dumps(
        {
            "AccessKeyId": ACCESS_KEY_ID_VAL,
            "Expiration": "EXPIRATION_DATE",
            "RoleArn": "TASK_ROLE_ARN",
            "SecretAccessKey": SECRET_ACCESS_KEY_VAL,
            "Token": SESSION_TOKEN_VAL,
        }
    )
    mocker.patch(
        "efs_utils_common.metadata.urlopen",
        return_value=MockUrlLibResponse(data=response),
    )
    credentials, credentials_source = aws_credentials.get_aws_security_credentials(
        config, True, "us-east-1", None, AWSCREDSURI
    )

    assert credentials["AccessKeyId"] == ACCESS_KEY_ID_VAL
    assert credentials["SecretAccessKey"] == SECRET_ACCESS_KEY_VAL
    assert credentials["Token"] == SESSION_TOKEN_VAL
    assert credentials_source == "ecs:" + AWSCREDSURI


def test_get_aws_security_credentials_get_instance_metadata_role_name_str(mocker):
    _test_get_aws_security_credentials_get_instance_metadata_role_name(
        mocker, is_name_str=True
    )


def test_get_aws_security_credentials_get_instance_metadata_role_name_str_with_token_fetch_error(
    mocker,
):
    for token_effect in [
        socket.timeout,
        HTTPError("url", 405, "Now Allowed", None, None),
        Exception("Unknown Error"),
    ]:
        _test_get_aws_security_credentials_get_instance_metadata_role_name(
            mocker,
            is_name_str=True,
            token_effects=[
                token_effect
                for _ in range(
                    0,
                    efs_utils_common.constants.DEFAULT_GET_AWS_EC2_METADATA_TOKEN_RETRY_COUNT,
                )
            ],
        )


def test_get_aws_security_credentials_get_instance_metadata_role_name_bytes(mocker):
    _test_get_aws_security_credentials_get_instance_metadata_role_name(
        mocker, is_name_str=False
    )


def test_get_aws_security_credentials_get_instance_metadata_role_name_bytes_with_token_fetch_error(
    mocker,
):
    for token_effect in [
        socket.timeout,
        HTTPError("url", 405, "Now Allowed", None, None),
        Exception("Unknown Error"),
    ]:
        _test_get_aws_security_credentials_get_instance_metadata_role_name(
            mocker,
            is_name_str=False,
            token_effects=[
                token_effect
                for _ in range(
                    0,
                    efs_utils_common.constants.DEFAULT_GET_AWS_EC2_METADATA_TOKEN_RETRY_COUNT,
                )
            ],
        )


def _test_get_aws_security_credentials_get_instance_metadata_role_name(
    mocker, is_name_str=True, token_effects=[MockUrlLibResponse(data="ABCDEFG==")]
):
    config = get_fake_config()
    mocker.patch.dict(os.environ, {})
    mocker.patch("os.path.exists", return_value=False)
    response = json.dumps(
        {
            "Code": "Success",
            "LastUpdated": "2019-10-25T14:41:42Z",
            "Type": "AWS-HMAC",
            "AccessKeyId": ACCESS_KEY_ID_VAL,
            "SecretAccessKey": SECRET_ACCESS_KEY_VAL,
            "Token": SESSION_TOKEN_VAL,
            "Expiration": "2019-10-25T21:17:24Z",
        }
    )
    if is_name_str:
        role_name_data = b"FAKE_IAM_ROLE_NAME"
    else:
        role_name_data = "FAKE_IAM_ROLE_NAME"

    side_effects = (
        token_effects
        + [MockUrlLibResponse(data=role_name_data)]
        + token_effects
        + [MockUrlLibResponse(data=response)]
    )
    mocker.patch("efs_utils_common.metadata.urlopen", side_effect=side_effects)

    credentials, credentials_source = aws_credentials.get_aws_security_credentials(
        config, True, "us-east-1", None
    )

    assert credentials["AccessKeyId"] == ACCESS_KEY_ID_VAL
    assert credentials["SecretAccessKey"] == SECRET_ACCESS_KEY_VAL
    assert credentials["Token"] == SESSION_TOKEN_VAL
    assert credentials_source == "metadata:"


def test_get_aws_security_credentials_no_credentials_found(mocker, capsys):
    config = get_fake_config()
    mocker.patch.dict(os.environ, {})
    mocker.patch("os.path.exists", return_value=False)
    mocker.patch("efs_utils_common.metadata.urlopen")

    with pytest.raises(SystemExit) as ex:
        aws_credentials.get_aws_security_credentials(config, True, "us-east-1", None)

    assert 0 != ex.value.code

    out, err = capsys.readouterr()
    assert (
        "AWS Access Key ID and Secret Access Key are not found in AWS credentials file"
        in err
    )
    assert (
        "from ECS credentials relative uri, or from the instance security credentials service"
        in err
    )


def test_get_aws_security_credentials_credentials_not_found_in_files_and_botocore_not_present(
    mocker, capsys
):
    config = get_fake_config()
    mocker.patch.dict(os.environ, {})
    mocker.patch("os.path.exists", return_value=False)
    mocker.patch("efs_utils_common.metadata.urlopen")
    aws_credentials.BOTOCORE_PRESENT = False

    with pytest.raises(SystemExit) as ex:
        aws_credentials.get_aws_security_credentials(
            config, True, "us-east-1", "default"
        )

    assert 0 != ex.value.code

    out, err = capsys.readouterr()
    assert "AWS security credentials not found in" in err
    assert "under named profile [default]" in err


def test_get_aws_security_credentials_botocore_present_get_assumed_profile_credentials(
    mocker,
):
    config = get_fake_config()
    mocker.patch.dict(os.environ, {})
    mocker.patch("os.path.exists", return_value=False)
    mocker.patch("efs_utils_common.metadata.urlopen")
    efs_utils_common.constants.BOTOCORE_PRESENT = True

    botocore_helper_resp = {
        "AccessKeyId": ACCESS_KEY_ID_VAL,
        "SecretAccessKey": SECRET_ACCESS_KEY_VAL,
        "Token": SESSION_TOKEN_VAL,
    }
    botocore_get_assumed_profile_credentials_mock = mocker.patch(
        "efs_utils_common.aws_credentials.botocore_credentials_helper",
        return_value=botocore_helper_resp,
    )

    credentials, credentials_source = aws_credentials.get_aws_security_credentials(
        config, True, "us-east-1", awsprofile="test-profile"
    )
    assert credentials["AccessKeyId"] == ACCESS_KEY_ID_VAL
    assert credentials["SecretAccessKey"] == SECRET_ACCESS_KEY_VAL
    assert credentials["Token"] == SESSION_TOKEN_VAL
    assert credentials_source == "named_profile:test-profile"
    utils.assert_called(botocore_get_assumed_profile_credentials_mock)


def _mock_botocore_session(mocker, expiry_time):
    # Build a fake botocore session whose credentials object mimics RefreshableCredentials
    # (carries _expiry_time) or plain Credentials (no _expiry_time) when expiry_time is None.
    frozen = mocker.MagicMock()
    frozen.access_key = ACCESS_KEY_ID_VAL
    frozen.secret_key = SECRET_ACCESS_KEY_VAL
    frozen.token = SESSION_TOKEN_VAL

    creds_object = mocker.MagicMock()
    creds_object.get_frozen_credentials.return_value = frozen
    if expiry_time is None:
        # Plain Credentials have no _expiry_time attribute at all.
        del creds_object._expiry_time
    else:
        creds_object._expiry_time = expiry_time

    session = mocker.MagicMock()
    session.get_credentials.return_value = creds_object

    aws_credentials.BOTOCORE_PRESENT = True
    mocker.patch("botocore.session.get_session", return_value=session)


def test_botocore_credentials_helper_surfaces_expiration(mocker):
    # An assumed-role/session profile carries an expiry (tz-aware UTC datetime); it must be
    # surfaced as an ISO-8601 Expiration string so the watchdog can refresh the cert ahead of it.
    from datetime import datetime, timezone

    _mock_botocore_session(mocker, datetime(2026, 8, 6, 0, 38, 37, tzinfo=timezone.utc))

    credentials = aws_credentials.botocore_credentials_helper("test-profile")

    assert credentials["AccessKeyId"] == ACCESS_KEY_ID_VAL
    assert credentials["Expiration"] == "2026-08-06T00:38:37Z"


def test_botocore_credentials_helper_no_expiration_for_static_profile(mocker):
    # A static profile has no expiry; no Expiration key is added and the caller falls back to
    # the fixed renewal interval.
    _mock_botocore_session(mocker, None)

    credentials = aws_credentials.botocore_credentials_helper("test-profile")

    assert credentials["AccessKeyId"] == ACCESS_KEY_ID_VAL
    assert "Expiration" not in credentials


def test_botocore_credentials_helper_ignores_non_datetime_expiry(mocker):
    # Defensive: _expiry_time is a private botocore attribute; if it is ever not a datetime, skip
    # surfacing Expiration (fall back to the fixed interval) rather than crash on strftime.
    _mock_botocore_session(mocker, "not-a-datetime")

    credentials = aws_credentials.botocore_credentials_helper("test-profile")

    assert credentials["AccessKeyId"] == ACCESS_KEY_ID_VAL
    assert "Expiration" not in credentials


def test_is_valid_credentials_expiration():
    # Whole-second ISO-8601 (every source's format once STS epochs are normalized) is accepted; absent,
    # non-ISO, fractional-second, and epoch values are rejected so callers do not persist a value
    # the watchdog cannot parse.
    assert (
        aws_credentials.is_valid_credentials_expiration("2026-08-06T00:38:37Z") is True
    )
    assert (
        aws_credentials.is_valid_credentials_expiration("2026-08-06T00:38:37.123Z")
        is False
    )
    assert aws_credentials.is_valid_credentials_expiration(None) is False
    assert aws_credentials.is_valid_credentials_expiration("") is False
    assert aws_credentials.is_valid_credentials_expiration("not-a-timestamp") is False
    assert aws_credentials.is_valid_credentials_expiration("1786127616") is False


def test_get_aws_security_credentials_credentials_not_found_in_aws_creds_uri(
    mocker, capsys
):
    config = get_fake_config()
    mocker.patch("efs_utils_common.metadata.urlopen")

    with pytest.raises(SystemExit) as ex:
        aws_credentials.get_aws_security_credentials(
            config, True, "us-east-1", "default", AWSCREDSURI
        )

    assert 0 != ex.value.code

    out, err = capsys.readouterr()
    assert "Unsuccessful retrieval of AWS security credentials at" in err


def test_credentials_file_helper_awsprofile_found_with_token(tmpdir):
    fake_file = get_fake_aws_config_file(tmpdir)
    config = get_fake_config(add_test_profile=True)

    config.set(DEFAULT_PROFILE, ACCESS_KEY_ID_KEY, WRONG_ACCESS_KEY_ID_VAL)
    config.set(DEFAULT_PROFILE, SECRET_ACCESS_KEY_KEY, WRONG_SECRET_ACCESS_KEY_VAL)
    config.set(DEFAULT_PROFILE, SESSION_TOKEN_KEY, WRONG_SESSION_TOKEN_VAL)
    config.set(AWSPROFILE, ACCESS_KEY_ID_KEY, ACCESS_KEY_ID_VAL)
    config.set(AWSPROFILE, SECRET_ACCESS_KEY_KEY, SECRET_ACCESS_KEY_VAL)
    config.set(AWSPROFILE, SESSION_TOKEN_KEY, SESSION_TOKEN_VAL)
    with open(fake_file, "w") as f:
        config.write(f)

    credentials = aws_credentials.credentials_file_helper(fake_file, AWSPROFILE)

    assert credentials["AccessKeyId"] == ACCESS_KEY_ID_VAL
    assert credentials["SecretAccessKey"] == SECRET_ACCESS_KEY_VAL
    assert credentials["Token"] == SESSION_TOKEN_VAL


def test_credentials_file_helper_awsprofile_found_without_token(caplog, tmpdir):
    caplog.set_level(logging.DEBUG)
    fake_file = get_fake_aws_config_file(tmpdir)
    config = get_fake_config(add_test_profile=True)

    config.set(DEFAULT_PROFILE, ACCESS_KEY_ID_KEY, WRONG_ACCESS_KEY_ID_VAL)
    config.set(DEFAULT_PROFILE, SECRET_ACCESS_KEY_KEY, WRONG_SECRET_ACCESS_KEY_VAL)
    config.set(AWSPROFILE, ACCESS_KEY_ID_KEY, ACCESS_KEY_ID_VAL)
    config.set(AWSPROFILE, SECRET_ACCESS_KEY_KEY, SECRET_ACCESS_KEY_VAL)
    with open(fake_file, "w") as f:
        config.write(f)

    credentials = aws_credentials.credentials_file_helper(
        fake_file, awsprofile=AWSPROFILE
    )

    assert credentials["AccessKeyId"] == ACCESS_KEY_ID_VAL
    assert credentials["SecretAccessKey"] == SECRET_ACCESS_KEY_VAL
    assert credentials["Token"] is None
    assert "aws_session_token" in [rec.message for rec in caplog.records][0]


def test_credentials_file_helper_awsprofile_not_found(caplog, tmpdir):
    caplog.set_level(logging.DEBUG)
    fake_file = os.path.join(str(tmpdir), "fake_aws_config")
    tmpdir.join("fake_aws_config").write("")

    credentials = aws_credentials.credentials_file_helper(fake_file, "default")

    assert credentials["AccessKeyId"] is None
    assert credentials["SecretAccessKey"] is None
    assert credentials["Token"] is None

    assert (
        "No [default] section found in config file %s" % fake_file
        in [rec.message for rec in caplog.records][0]
    )


def test_credentials_file_helper_awsprofile_found_missing_key(caplog, tmpdir):
    caplog.set_level(logging.DEBUG)
    fake_file = os.path.join(str(tmpdir), "fake_aws_config")
    tmpdir.join("fake_aws_config").write(
        "[default]\naws_access_key_id = WRONG_AWS_ACCESS_KEY_ID\n"
        "aws_secret_access_key = WRONG_AWS_SECRET_ACCESS_KEY\n\n"
        "[test_profile]\naws_secret_access_key = FAKE_AWS_SECRET_ACCESS_KEY"
    )

    credentials = aws_credentials.credentials_file_helper(fake_file, "test_profile")

    assert credentials["AccessKeyId"] is None
    assert credentials["SecretAccessKey"] is None
    assert credentials["Token"] is None

    assert (
        "aws_access_key_id or aws_secret_access_key not found in %s under named profile [test_profile]"
        % fake_file
        in [rec.message for rec in caplog.records][0]
    )


def test_get_aws_security_credentials_from_webidentity_passed_in_both_params(mocker):
    config = get_fake_config()
    creds_mocked = {
        "AccessKeyId": ACCESS_KEY_ID_VAL,
        "SecretAccessKey": SECRET_ACCESS_KEY_VAL,
        "Token": SESSION_TOKEN_VAL,
    }
    credentials_source_mocked = "webidentity:" + ",".join(
        [WEB_IDENTITY_ROLE_ARN, WEB_IDENTITY_TOKEN_FILE]
    )

    mocker.patch.dict(os.environ, {})
    mocker.patch(
        "efs_utils_common.aws_credentials.get_aws_security_credentials_from_webidentity",
        return_value=(creds_mocked, credentials_source_mocked),
    )

    credentials, credentials_source = aws_credentials.get_aws_security_credentials(
        config,
        True,
        "us-east-1",
        jwt_path=WEB_IDENTITY_TOKEN_FILE,
        role_arn=WEB_IDENTITY_ROLE_ARN,
    )

    assert credentials["AccessKeyId"] == ACCESS_KEY_ID_VAL
    assert credentials["SecretAccessKey"] == SECRET_ACCESS_KEY_VAL
    assert credentials["Token"] == SESSION_TOKEN_VAL
    assert credentials_source == credentials_source_mocked


def test_get_aws_security_credentials_from_webidentity_passed_in_one_param(
    mocker, capsys
):
    config = get_fake_config(False)
    creds_mocked = {
        "AccessKeyId": ACCESS_KEY_ID_VAL,
        "SecretAccessKey": SECRET_ACCESS_KEY_VAL,
        "Token": SESSION_TOKEN_VAL,
    }
    credentials_source_mocked = "webidentity:" + ",".join(
        [WEB_IDENTITY_ROLE_ARN, WEB_IDENTITY_TOKEN_FILE]
    )

    mocker.patch.dict(os.environ, {})
    mocker.patch(
        "efs_utils_common.aws_credentials.get_aws_security_credentials_from_webidentity",
        return_value=(creds_mocked, credentials_source_mocked),
    )
    mocker.patch(
        "efs_utils_common.aws_credentials.get_iam_role_name", return_value=None
    )

    with pytest.raises(SystemExit) as ex:
        aws_credentials.get_aws_security_credentials(
            config, True, "us-east-1", jwt_path=WEB_IDENTITY_TOKEN_FILE
        )

    assert 0 != ex.value.code

    out, err = capsys.readouterr()
    assert (
        "AWS Access Key ID and Secret Access Key are not found in AWS credentials file"
        in err
    )
    assert (
        "from ECS credentials relative uri, or from the instance security credentials service"
        in err
    )


def _well_formed_webidentity_response():
    return {
        "AssumeRoleWithWebIdentityResponse": {
            "AssumeRoleWithWebIdentityResult": {
                "Credentials": {
                    "AccessKeyId": ACCESS_KEY_ID_VAL,
                    "SecretAccessKey": SECRET_ACCESS_KEY_VAL,
                    "SessionToken": SESSION_TOKEN_VAL,
                }
            }
        }
    }


def test_get_aws_security_credentials_from_webidentity_real_builds_sts_url_and_parses_creds(
    mocker,
):
    # Exercises the REAL get_aws_security_credentials_from_webidentity STS path,
    # mocking only the token-file open and the url_request_helper I/O boundary.
    config = get_fake_config_with_dns_suffix("amazonaws.com")
    token_content = "FAKE_WEB_IDENTITY_JWT"

    mocker.patch("builtins.open", mocker.mock_open(read_data=token_content))
    url_request_mock = mocker.patch(
        "efs_utils_common.aws_credentials.url_request_helper",
        return_value=_well_formed_webidentity_response(),
    )

    credentials, credentials_source = (
        aws_credentials.get_aws_security_credentials_from_webidentity(
            config,
            WEB_IDENTITY_ROLE_ARN,
            WEB_IDENTITY_TOKEN_FILE,
            "us-east-1",
            is_fatal=False,
        )
    )

    # (a) the AssumeRoleWithWebIdentity STS URL is built correctly
    requested_url = url_request_mock.call_args[0][1]
    parsed = urlparse(requested_url)
    assert parsed.scheme == "https"
    assert parsed.netloc == "sts.us-east-1.amazonaws.com"
    assert parsed.path == "/"
    query = parse_qs(parsed.query)
    assert query["Action"] == ["AssumeRoleWithWebIdentity"]
    assert query["Version"] == ["2011-06-15"]
    assert query["RoleArn"] == [WEB_IDENTITY_ROLE_ARN]
    assert query["RoleSessionName"] == ["efs-mount-helper"]
    assert query["WebIdentityToken"] == [token_content]
    # JSON response is requested from STS
    assert url_request_mock.call_args[1]["headers"] == {"Accept": "application/json"}

    # (b) a well-formed response yields Credentials plus a webidentity: source
    assert credentials["AccessKeyId"] == ACCESS_KEY_ID_VAL
    assert credentials["SecretAccessKey"] == SECRET_ACCESS_KEY_VAL
    assert credentials["Token"] == SESSION_TOKEN_VAL
    assert credentials_source == "webidentity:" + ",".join(
        [WEB_IDENTITY_ROLE_ARN, WEB_IDENTITY_TOKEN_FILE]
    )


def test_get_aws_security_credentials_from_webidentity_carries_expiration(mocker):
    # The STS Credentials.Expiration must be surfaced so the watchdog can schedule the cert
    # refresh ahead of it. When STS omits Expiration, the returned value is None.
    config = get_fake_config_with_dns_suffix("amazonaws.com")
    mocker.patch("builtins.open", mocker.mock_open(read_data="FAKE_WEB_IDENTITY_JWT"))

    response = _well_formed_webidentity_response()
    expiration = "2019-10-25T21:17:24Z"
    response["AssumeRoleWithWebIdentityResponse"]["AssumeRoleWithWebIdentityResult"][
        "Credentials"
    ]["Expiration"] = expiration
    mocker.patch(
        "efs_utils_common.aws_credentials.url_request_helper", return_value=response
    )

    credentials, _ = aws_credentials.get_aws_security_credentials_from_webidentity(
        config,
        WEB_IDENTITY_ROLE_ARN,
        WEB_IDENTITY_TOKEN_FILE,
        "us-east-1",
        is_fatal=False,
    )
    assert credentials["Expiration"] == expiration

    # No Expiration in the STS response => Expiration key present but None.
    mocker.patch(
        "efs_utils_common.aws_credentials.url_request_helper",
        return_value=_well_formed_webidentity_response(),
    )
    credentials, _ = aws_credentials.get_aws_security_credentials_from_webidentity(
        config,
        WEB_IDENTITY_ROLE_ARN,
        WEB_IDENTITY_TOKEN_FILE,
        "us-east-1",
        is_fatal=False,
    )
    assert credentials["Expiration"] is None


def test_get_aws_security_credentials_from_webidentity_normalizes_epoch_expiration(
    mocker,
):
    # STS JSON returns Expiration as epoch seconds; value captured from a real response.
    config = get_fake_config_with_dns_suffix("amazonaws.com")
    mocker.patch("builtins.open", mocker.mock_open(read_data="FAKE_WEB_IDENTITY_JWT"))
    response = _well_formed_webidentity_response()
    response["AssumeRoleWithWebIdentityResponse"]["AssumeRoleWithWebIdentityResult"][
        "Credentials"
    ]["Expiration"] = 1794443502.0
    mocker.patch(
        "efs_utils_common.aws_credentials.url_request_helper", return_value=response
    )

    credentials, _ = aws_credentials.get_aws_security_credentials_from_webidentity(
        config,
        WEB_IDENTITY_ROLE_ARN,
        WEB_IDENTITY_TOKEN_FILE,
        "us-east-1",
        is_fatal=False,
    )

    assert credentials["Expiration"] == "2026-11-12T00:31:42Z"
    assert aws_credentials.is_valid_credentials_expiration(credentials["Expiration"])


@pytest.mark.parametrize(
    "expiration, expected",
    [
        (1794443502.0, "2026-11-12T00:31:42Z"),
        (1794443502, "2026-11-12T00:31:42Z"),
        (1794443502.9, "2026-11-12T00:31:42Z"),
        ("2026-11-12T00:31:42Z", "2026-11-12T00:31:42Z"),
        (None, None),
        (True, True),
        (1e20, None),
    ],
)
def test_normalize_sts_credentials_expiration(expiration, expected):
    assert aws_credentials.normalize_sts_credentials_expiration(expiration) == expected


def test_normalize_sts_credentials_expiration_warns_on_conversion_failure(caplog):
    with caplog.at_level(logging.WARNING):
        assert aws_credentials.normalize_sts_credentials_expiration(1e20) is None

    assert len(caplog.records) == 1
    assert 'Could not convert STS credential expiration "1e+20"' in caplog.text


def test_normalize_sts_credentials_expiration_converts_without_warning(caplog):
    with caplog.at_level(logging.WARNING):
        aws_credentials.normalize_sts_credentials_expiration(1794443502.0)

    assert caplog.records == []


def test_get_aws_security_credentials_from_webidentity_real_is_fatal_failure(
    mocker, capsys
):
    # When STS returns nothing and is_fatal=True, the real path must fatal (SystemExit).
    config = get_fake_config_with_dns_suffix("amazonaws.com")

    mocker.patch("builtins.open", mocker.mock_open(read_data="FAKE_JWT"))
    mocker.patch(
        "efs_utils_common.aws_credentials.url_request_helper", return_value=None
    )

    with pytest.raises(SystemExit) as ex:
        aws_credentials.get_aws_security_credentials_from_webidentity(
            config,
            WEB_IDENTITY_ROLE_ARN,
            WEB_IDENTITY_TOKEN_FILE,
            "us-east-1",
            is_fatal=True,
        )

    assert ex.value.code != 0
    _, err = capsys.readouterr()
    assert "Unsuccessful retrieval of AWS security credentials at" in err


def test_get_aws_security_credentials_from_webidentity_real_not_fatal_returns_none(
    mocker,
):
    # Malformed response (missing SessionToken) with is_fatal=False returns (None, None).
    config = get_fake_config_with_dns_suffix("amazonaws.com")

    mocker.patch("builtins.open", mocker.mock_open(read_data="FAKE_JWT"))
    mocker.patch(
        "efs_utils_common.aws_credentials.url_request_helper",
        return_value={
            "AssumeRoleWithWebIdentityResponse": {
                "AssumeRoleWithWebIdentityResult": {
                    "Credentials": {
                        "AccessKeyId": ACCESS_KEY_ID_VAL,
                        "SecretAccessKey": SECRET_ACCESS_KEY_VAL,
                    }
                }
            }
        },
    )

    credentials, credentials_source = (
        aws_credentials.get_aws_security_credentials_from_webidentity(
            config,
            WEB_IDENTITY_ROLE_ARN,
            WEB_IDENTITY_TOKEN_FILE,
            "us-east-1",
            is_fatal=False,
        )
    )

    assert credentials is None
    assert credentials_source is None


def test_get_aws_security_credentials_webidentity_from_env_vars(mocker):
    # Exercises the WEB_IDENTITY_ROLE_ARN_ENV / WEB_IDENTITY_TOKEN_FILE_ENV entry
    # branch in get_aws_security_credentials, which resolves via the real
    # get_aws_security_credentials_from_webidentity path.
    config = get_fake_config_with_dns_suffix("amazonaws.com")
    token_content = "FAKE_WEB_IDENTITY_JWT"

    mocker.patch.dict(
        os.environ,
        {
            "AWS_ROLE_ARN": WEB_IDENTITY_ROLE_ARN,
            "AWS_WEB_IDENTITY_TOKEN_FILE": WEB_IDENTITY_TOKEN_FILE,
        },
    )
    mocker.patch("os.path.exists", return_value=False)
    mocker.patch("builtins.open", mocker.mock_open(read_data=token_content))
    mocker.patch(
        "efs_utils_common.aws_credentials.url_request_helper",
        return_value=_well_formed_webidentity_response(),
    )

    credentials, credentials_source = aws_credentials.get_aws_security_credentials(
        config, True, "us-east-1"
    )

    assert credentials["AccessKeyId"] == ACCESS_KEY_ID_VAL
    assert credentials["SecretAccessKey"] == SECRET_ACCESS_KEY_VAL
    assert credentials["Token"] == SESSION_TOKEN_VAL
    assert credentials_source == "webidentity:" + ",".join(
        [WEB_IDENTITY_ROLE_ARN, WEB_IDENTITY_TOKEN_FILE]
    )


def test_get_sts_endpoint_url_standard_region(mocker):
    config = get_fake_config_with_dns_suffix("amazonaws.com")
    assert (
        aws_credentials.get_sts_endpoint_url(config, "us-east-1")
        == "https://sts.us-east-1.amazonaws.com/"
    )


def test_get_sts_endpoint_url_remaps_on_aws(mocker):
    # An S3 Files "on.aws" dns_name_suffix must map to the STS "amazonaws.com" domain.
    config = get_fake_config_with_dns_suffix("on.aws")
    assert (
        aws_credentials.get_sts_endpoint_url(config, "us-east-1")
        == "https://sts.us-east-1.amazonaws.com/"
    )


def test_get_sts_endpoint_url_remaps_on_amazonwebservices_cn(mocker):
    # The China "on.amazonwebservices.com.cn" suffix must map to "amazonaws.com.cn".
    config = get_fake_config_with_dns_suffix("on.amazonwebservices.com.cn")
    assert (
        aws_credentials.get_sts_endpoint_url(config, "cn-north-1")
        == "https://sts.cn-north-1.amazonaws.com.cn/"
    )


class StsFipsEndpointCase(NamedTuple):
    region: str
    dns_name_suffix: str
    expected_url: str


# With FIPS on: the URL botocore resolves for STS with use_fips_endpoint=True in a region
# that has FIPS endpoints, and the standard URL in a region that has none.
STS_FIPS_ENDPOINT_CASES: list[StsFipsEndpointCase] = [
    StsFipsEndpointCase(
        region="us-east-2",
        dns_name_suffix="amazonaws.com",
        expected_url="https://sts-fips.us-east-2.amazonaws.com/",
    ),
    StsFipsEndpointCase(
        region="us-east-2",
        dns_name_suffix="on.aws",
        expected_url="https://sts-fips.us-east-2.amazonaws.com/",
    ),
    StsFipsEndpointCase(
        region="us-gov-west-1",
        dns_name_suffix="amazonaws.com",
        expected_url="https://sts.us-gov-west-1.amazonaws.com/",
    ),
    StsFipsEndpointCase(
        region="ca-central-1",
        dns_name_suffix="amazonaws.com",
        expected_url="https://sts-fips.ca-central-1.amazonaws.com/",
    ),
    StsFipsEndpointCase(
        region="eu-west-2",
        dns_name_suffix="amazonaws.com",
        expected_url="https://sts.eu-west-2.amazonaws.com/",
    ),
    StsFipsEndpointCase(
        region="cn-north-1",
        dns_name_suffix="on.amazonwebservices.com.cn",
        expected_url="https://sts.cn-north-1.amazonaws.com.cn/",
    ),
]


def get_fake_config_with_fips_mode(
    dns_name_suffix: str,
    fips_mode_enabled: bool,
) -> ConfigParser:
    config: ConfigParser = get_fake_config_with_dns_suffix(dns_name_suffix)
    config.set(
        section="mount",
        option="fips_mode_enabled",
        value=str(fips_mode_enabled).lower(),
    )
    return config


@pytest.mark.parametrize(
    argnames="case",
    argvalues=STS_FIPS_ENDPOINT_CASES,
)
def test_get_sts_endpoint_url_with_fips_mode_enabled(case: StsFipsEndpointCase) -> None:
    config: ConfigParser = get_fake_config_with_fips_mode(
        dns_name_suffix=case.dns_name_suffix,
        fips_mode_enabled=True,
    )
    assert (
        aws_credentials.get_sts_endpoint_url(
            config=config,
            region=case.region,
        )
        == case.expected_url
    )


def test_get_sts_endpoint_url_with_fips_endpoint_env(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv(
        name=constants.AWS_FIPS_ENDPOINT_CONFIG_ENV,
        value="true",
    )
    config: ConfigParser = get_fake_config_with_fips_mode(
        dns_name_suffix="amazonaws.com",
        fips_mode_enabled=False,
    )
    assert (
        aws_credentials.get_sts_endpoint_url(
            config=config,
            region="us-east-2",
        )
        == "https://sts-fips.us-east-2.amazonaws.com/"
    )


def test_get_sts_endpoint_url_with_fips_off() -> None:
    config: ConfigParser = get_fake_config_with_fips_mode(
        dns_name_suffix="amazonaws.com",
        fips_mode_enabled=False,
    )
    assert (
        aws_credentials.get_sts_endpoint_url(
            config=config,
            region="us-east-2",
        )
        == "https://sts.us-east-2.amazonaws.com/"
    )


def test_get_aws_security_credentials_from_webidentity_calls_sts_fips_endpoint(
    mocker,
) -> None:
    # The AssumeRoleWithWebIdentity request is sent to the FIPS host.
    config: ConfigParser = get_fake_config_with_fips_mode(
        dns_name_suffix="amazonaws.com",
        fips_mode_enabled=True,
    )
    mocker.patch(
        target="builtins.open",
        new=mocker.mock_open(read_data="FAKE_JWT"),
    )
    url_request_mock = mocker.patch(
        target="efs_utils_common.aws_credentials.url_request_helper",
        return_value=None,
    )

    aws_credentials.get_aws_security_credentials_from_webidentity(
        config=config,
        role_arn=WEB_IDENTITY_ROLE_ARN,
        token_file=WEB_IDENTITY_TOKEN_FILE,
        region="us-east-2",
        is_fatal=False,
    )

    requested_url: str = url_request_mock.call_args.args[1]
    assert urlparse(requested_url).netloc == "sts-fips.us-east-2.amazonaws.com"


def mock_failed_webidentity_call_before_instance_role(
    mocker: MockFixture,
    instance_role_credentials: dict[str, str],
) -> MagicMock:
    """Make the web identity STS call return nothing and the instance role return credentials.

    Returns the mock of the instance role lookup, so a test can assert whether the chain reached it.
    """
    mocker.patch.dict(
        in_dict=os.environ,
        values={},
    )
    mocker.patch(
        target="os.path.exists",
        return_value=False,
    )
    mocker.patch(
        target="builtins.open",
        new=mocker.mock_open(read_data="FAKE_JWT"),
    )
    mocker.patch(
        target="efs_utils_common.aws_credentials.url_request_helper",
        return_value=None,
    )
    mocker.patch(
        target="efs_utils_common.aws_credentials.get_iam_role_name",
        return_value="FAKE_IAM_ROLE_NAME",
    )
    instance_role_mock: MagicMock = mocker.patch(
        target="efs_utils_common.aws_credentials.get_aws_security_credentials_from_instance_metadata",
        return_value=(instance_role_credentials, "metadata:"),
    )
    return instance_role_mock


INSTANCE_ROLE_CREDENTIALS: dict[str, str] = {
    "AccessKeyId": ACCESS_KEY_ID_VAL,
    "SecretAccessKey": SECRET_ACCESS_KEY_VAL,
    "Token": SESSION_TOKEN_VAL,
}


@pytest.mark.parametrize(
    argnames="region",
    argvalues=[
        "us-east-2",
        "eu-west-2",
    ],
)
def test_get_aws_security_credentials_webidentity_failure_with_fips_on_falls_through(
    mocker: MockFixture,
    region: str,
) -> None:
    # With FIPS on, a failed web identity call falls through to the instance role, in a
    # region with FIPS endpoints and in one without, as with FIPS off.
    config: ConfigParser = get_fake_config_with_fips_mode(
        dns_name_suffix="amazonaws.com",
        fips_mode_enabled=True,
    )
    instance_role_mock = mock_failed_webidentity_call_before_instance_role(
        mocker=mocker,
        instance_role_credentials=INSTANCE_ROLE_CREDENTIALS,
    )

    credentials, credentials_source = aws_credentials.get_aws_security_credentials(
        config=config,
        use_iam=True,
        region=region,
        jwt_path=WEB_IDENTITY_TOKEN_FILE,
        role_arn=WEB_IDENTITY_ROLE_ARN,
    )

    instance_role_mock.assert_called_once()
    assert credentials == INSTANCE_ROLE_CREDENTIALS
    assert credentials_source == "metadata:"


def test_get_aws_security_credentials_webidentity_failure_with_fips_off_falls_through(
    mocker: MockFixture,
) -> None:
    # With FIPS off, a failed web identity call falls through to the instance role.
    config: ConfigParser = get_fake_config_with_fips_mode(
        dns_name_suffix="amazonaws.com",
        fips_mode_enabled=False,
    )
    instance_role_mock = mock_failed_webidentity_call_before_instance_role(
        mocker=mocker,
        instance_role_credentials=INSTANCE_ROLE_CREDENTIALS,
    )

    credentials, credentials_source = aws_credentials.get_aws_security_credentials(
        config=config,
        use_iam=True,
        region="eu-west-2",
        jwt_path=WEB_IDENTITY_TOKEN_FILE,
        role_arn=WEB_IDENTITY_ROLE_ARN,
    )

    instance_role_mock.assert_called_once()
    assert credentials == INSTANCE_ROLE_CREDENTIALS
    assert credentials_source == "metadata:"


def test_get_aws_security_credentials_pod_identity(mocker):
    config = get_fake_config()
    token_content = "fake-token"
    response = json.dumps(
        {
            "AccessKeyId": ACCESS_KEY_ID_VAL,
            "SecretAccessKey": SECRET_ACCESS_KEY_VAL,
            "Token": SESSION_TOKEN_VAL,
        }
    )

    mocker.patch.dict(
        os.environ,
        {
            AWS_CONTAINER_CREDS_FULL_URI_ENV: POD_IDENTITY_CREDS_URI,
            AWS_CONTAINER_AUTH_TOKEN_FILE_ENV: POD_IDENTITY_TOKEN_FILE,
        },
    )

    mocker.patch("builtins.open", mocker.mock_open(read_data=token_content))

    mocker.patch(
        "efs_utils_common.aws_credentials.url_request_helper",
        return_value=json.loads(response),
    )
    mocker.patch("os.path.exists", return_value=False)
    mocker.patch(
        "efs_utils_common.aws_credentials.get_iam_role_name", return_value=None
    )

    credentials, credentials_source = aws_credentials.get_aws_security_credentials(
        config, True, "us-east-1"
    )

    assert credentials["AccessKeyId"] == ACCESS_KEY_ID_VAL
    assert credentials["SecretAccessKey"] == SECRET_ACCESS_KEY_VAL
    assert credentials["Token"] == SESSION_TOKEN_VAL
    assert (
        credentials_source
        == f"podidentity:{POD_IDENTITY_CREDS_URI},{POD_IDENTITY_TOKEN_FILE}"
    )


def test_get_aws_security_credentials_pod_identity_invalid_token_file(mocker):
    config = get_fake_config()
    creds_uri = "http://169.254.170.23/v1/credentials"
    token_file = "/nonexistent/file"

    mocker.patch.dict(
        os.environ,
        {
            AWS_CONTAINER_CREDS_FULL_URI_ENV: creds_uri,
            AWS_CONTAINER_AUTH_TOKEN_FILE_ENV: token_file,
        },
    )

    mocker.patch("builtins.open", side_effect=IOError("File not found"))

    with pytest.raises(SystemExit) as ex:
        aws_credentials.get_aws_security_credentials_from_pod_identity(config, True)

    assert ex.value.code == 1


def test_get_aws_security_credentials_pod_identity_token_invalid_characters_fatal(
    mocker, capsys
):
    # A token containing \r/\n is rejected; with is_fatal=True it must fatal (SystemExit)
    # and must NOT reach url_request_helper.
    config = get_fake_config()

    mocker.patch.dict(
        os.environ,
        {
            AWS_CONTAINER_CREDS_FULL_URI_ENV: POD_IDENTITY_CREDS_URI,
            AWS_CONTAINER_AUTH_TOKEN_FILE_ENV: POD_IDENTITY_TOKEN_FILE,
        },
    )
    # .strip() removes leading/trailing whitespace, so embed the newline internally.
    mocker.patch("builtins.open", mocker.mock_open(read_data="bad\ntoken"))
    url_request_mock = mocker.patch(
        "efs_utils_common.aws_credentials.url_request_helper"
    )

    with pytest.raises(SystemExit) as ex:
        aws_credentials.get_aws_security_credentials_from_pod_identity(config, True)

    assert ex.value.code != 0
    _, err = capsys.readouterr()
    assert "AWS Container Auth Token contains invalid characters" in err
    url_request_mock.assert_not_called()


def test_get_aws_security_credentials_pod_identity_token_invalid_characters_not_fatal(
    mocker,
):
    # Same invalid-character token, is_fatal=False -> returns (None, None), no I/O.
    config = get_fake_config()

    mocker.patch.dict(
        os.environ,
        {
            AWS_CONTAINER_CREDS_FULL_URI_ENV: POD_IDENTITY_CREDS_URI,
            AWS_CONTAINER_AUTH_TOKEN_FILE_ENV: POD_IDENTITY_TOKEN_FILE,
        },
    )
    mocker.patch("builtins.open", mocker.mock_open(read_data="bad\rtoken"))
    url_request_mock = mocker.patch(
        "efs_utils_common.aws_credentials.url_request_helper"
    )

    credentials, credentials_source = (
        aws_credentials.get_aws_security_credentials_from_pod_identity(config, False)
    )

    assert credentials is None
    assert credentials_source is None
    url_request_mock.assert_not_called()


def test_get_aws_security_credentials_pod_identity_incomplete_response_fatal(
    mocker, capsys
):
    # A response missing required credential keys with is_fatal=True must fatal.
    config = get_fake_config()

    mocker.patch.dict(
        os.environ,
        {
            AWS_CONTAINER_CREDS_FULL_URI_ENV: POD_IDENTITY_CREDS_URI,
            AWS_CONTAINER_AUTH_TOKEN_FILE_ENV: POD_IDENTITY_TOKEN_FILE,
        },
    )
    mocker.patch("builtins.open", mocker.mock_open(read_data="fake-token"))
    mocker.patch(
        "efs_utils_common.aws_credentials.url_request_helper",
        return_value={"AccessKeyId": ACCESS_KEY_ID_VAL},
    )

    with pytest.raises(SystemExit) as ex:
        aws_credentials.get_aws_security_credentials_from_pod_identity(config, True)

    assert ex.value.code != 0
    _, err = capsys.readouterr()
    assert "Unsuccessful retrieval of AWS security credentials" in err


def test_get_aws_security_credentials_pod_identity_empty_response_not_fatal(mocker):
    # Empty response (None) with is_fatal=False returns (None, None).
    config = get_fake_config()

    mocker.patch.dict(
        os.environ,
        {
            AWS_CONTAINER_CREDS_FULL_URI_ENV: POD_IDENTITY_CREDS_URI,
            AWS_CONTAINER_AUTH_TOKEN_FILE_ENV: POD_IDENTITY_TOKEN_FILE,
        },
    )
    mocker.patch("builtins.open", mocker.mock_open(read_data="fake-token"))
    mocker.patch(
        "efs_utils_common.aws_credentials.url_request_helper", return_value=None
    )

    credentials, credentials_source = (
        aws_credentials.get_aws_security_credentials_from_pod_identity(config, False)
    )

    assert credentials is None
    assert credentials_source is None
