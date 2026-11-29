# Copyright 2017-2018 Amazon.com, Inc. and its affiliates. All Rights Reserved.
#
# Licensed under the MIT License. See the LICENSE accompanying this file
# for the specific language governing permissions and limitations under
# the License.
import json
import logging
import os
import socket
from typing import NamedTuple, Optional

try:
    from urllib.parse import parse_qs, urlparse
except ImportError:
    from urlparse import parse_qs, urlparse

import pytest

import efs_utils_common.constants as constants
import watchdog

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

ROLE_ARN = "fake_role_arn"
WEB_IDENTITY_TOKEN_FILE = "/fake_web_identity_token_file"


@pytest.fixture(autouse=True)
def unset_fips_endpoint_env(monkeypatch: pytest.MonkeyPatch) -> None:
    # The STS endpoint depends on AWS_USE_FIPS_ENDPOINT, so a value set in the shell
    # running the tests would change the expected URLs.
    monkeypatch.delenv(
        name=watchdog.AWS_FIPS_ENDPOINT_CONFIG_ENV,
        raising=False,
    )


AWS_CONFIG_FILE = "fake_aws_config"
DEFAULT_PROFILE = "DEFAULT"
AWSPROFILE = "test_profile"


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


POD_IDENTITY_CREDS_URI = "http://169.254.170.23/v1/credentials"
POD_IDENTITY_TOKEN_FILE = (
    "/var/run/secrets/pods.eks.amazonaws.com/serviceaccount/eks-pod-identity-token"
)


def test_get_aws_security_credentials_credentials_file_found_credentials_found_without_token(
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
    mocker.patch("watchdog.credentials_file_helper", return_value=file_helper_resp)

    credentials = watchdog.get_aws_security_credentials(
        config, "credentials:default", "us-east-1"
    )

    assert credentials["AccessKeyId"] == ACCESS_KEY_ID_VAL
    assert credentials["SecretAccessKey"] == SECRET_ACCESS_KEY_VAL
    assert credentials["Token"] is None


def test_get_aws_security_credentials_config_file_found_credentials_found_without_token(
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
    mocker.patch("watchdog.credentials_file_helper", return_value=file_helper_resp)

    credentials = watchdog.get_aws_security_credentials(
        config, "config:default", "us-east-1"
    )

    assert credentials["AccessKeyId"] == ACCESS_KEY_ID_VAL
    assert credentials["SecretAccessKey"] == SECRET_ACCESS_KEY_VAL
    assert credentials["Token"] is None


def test_get_aws_security_credentials_credentials_file_found_credentials_found(mocker):
    config = get_fake_config()
    file_helper_resp = {
        "AccessKeyId": ACCESS_KEY_ID_VAL,
        "SecretAccessKey": SECRET_ACCESS_KEY_VAL,
        "Token": SESSION_TOKEN_VAL,
    }

    mocker.patch.dict(os.environ, {})
    mocker.patch("os.path.exists", return_value=True)
    mocker.patch("watchdog.credentials_file_helper", return_value=file_helper_resp)

    credentials = watchdog.get_aws_security_credentials(
        config, "credentials:default", "us-east-1"
    )

    assert credentials["AccessKeyId"] == ACCESS_KEY_ID_VAL
    assert credentials["SecretAccessKey"] == SECRET_ACCESS_KEY_VAL
    assert credentials["Token"] is SESSION_TOKEN_VAL


def test_get_aws_security_credentials_config_file_found_credentials_found(mocker):
    config = get_fake_config()
    file_helper_resp = {
        "AccessKeyId": ACCESS_KEY_ID_VAL,
        "SecretAccessKey": SECRET_ACCESS_KEY_VAL,
        "Token": SESSION_TOKEN_VAL,
    }

    mocker.patch.dict(os.environ, {})
    mocker.patch("os.path.exists", return_value=True)
    mocker.patch("watchdog.credentials_file_helper", return_value=file_helper_resp)

    credentials = watchdog.get_aws_security_credentials(
        config, "config:default", "us-east-1"
    )

    assert credentials["AccessKeyId"] == ACCESS_KEY_ID_VAL
    assert credentials["SecretAccessKey"] == SECRET_ACCESS_KEY_VAL
    assert credentials["Token"] is SESSION_TOKEN_VAL


def test_get_aws_security_credentials_ecs(mocker):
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
    mocker.patch("watchdog.urlopen", return_value=MockUrlLibResponse(data=response))

    credentials = watchdog.get_aws_security_credentials(
        config, "ecs:fake_uri", "us-east-1"
    )

    assert credentials["AccessKeyId"] == ACCESS_KEY_ID_VAL
    assert credentials["SecretAccessKey"] == SECRET_ACCESS_KEY_VAL
    assert credentials["Token"] == SESSION_TOKEN_VAL


def test_get_aws_security_credentials_instance_metadata_role_name_str(mocker):
    _test_get_aws_security_credentials_instance_metadata_role_name(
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
        _test_get_aws_security_credentials_instance_metadata_role_name(
            mocker, is_name_str=True, token_effects=[token_effect]
        )


def test_get_aws_security_credentials_instance_metadata_role_name_bytes(mocker):
    _test_get_aws_security_credentials_instance_metadata_role_name(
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
        _test_get_aws_security_credentials_instance_metadata_role_name(
            mocker, is_name_str=False, token_effects=[token_effect]
        )


def _test_get_aws_security_credentials_instance_metadata_role_name(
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
    mocker.patch("watchdog.urlopen", side_effect=side_effects)

    credentials = watchdog.get_aws_security_credentials(
        config, "metadata:", "us-east-1"
    )

    assert credentials["AccessKeyId"] == ACCESS_KEY_ID_VAL
    assert credentials["SecretAccessKey"] == SECRET_ACCESS_KEY_VAL
    assert credentials["Token"] == SESSION_TOKEN_VAL


def test_get_aws_security_credentials_not_found_bad_credentials_source():
    config = get_fake_config()
    credentials = watchdog.get_aws_security_credentials(
        config, "dummy:source", "us-east-1"
    )
    assert not credentials


def test_get_aws_security_credentials_not_found_file_not_found(mocker):
    config = get_fake_config()
    mocker.patch("os.path.exists", return_value=False)
    credentials = watchdog.get_aws_security_credentials(
        config, "credentials:default", "us-east-1"
    )
    assert not credentials


def test_get_aws_security_credentials_not_found_file_found_no_creds(mocker):
    config = get_fake_config()
    file_helper_resp = {"AccessKeyId": None, "SecretAccessKey": None, "Token": None}
    mocker.patch("os.path.exists", return_value=True)
    mocker.patch("watchdog.credentials_file_helper", return_value=file_helper_resp)
    credentials = watchdog.get_aws_security_credentials(
        config, "credentials:default", "us-east-1"
    )
    assert not credentials


def test_get_aws_security_credentials_ecs_no_response(mocker):
    config = get_fake_config()
    mocker.patch("watchdog.url_request_helper", return_value=None)
    credentials = watchdog.get_aws_security_credentials(
        config, "ecs:fake_uri", "us-east-1"
    )
    assert not credentials


def test_get_aws_security_credentials_instance_metadata_no_response(mocker):
    config = get_fake_config()
    mocker.patch("watchdog.url_request_helper", return_value=None)
    credentials = watchdog.get_aws_security_credentials(
        config, "metadata:", "us-east-1"
    )
    assert not credentials


def test_credentials_file_helper_found_with_token(tmpdir):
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

    credentials = watchdog.credentials_file_helper(fake_file, AWSPROFILE)

    assert credentials["AccessKeyId"] == ACCESS_KEY_ID_VAL
    assert credentials["SecretAccessKey"] == SECRET_ACCESS_KEY_VAL
    assert credentials["Token"] == SESSION_TOKEN_VAL


def test_credentials_file_helper_found_without_token(caplog, tmpdir):
    caplog.set_level(logging.DEBUG)
    fake_file = get_fake_aws_config_file(tmpdir)
    config = get_fake_config(add_test_profile=True)

    config.set(DEFAULT_PROFILE, ACCESS_KEY_ID_KEY, WRONG_ACCESS_KEY_ID_VAL)
    config.set(DEFAULT_PROFILE, SECRET_ACCESS_KEY_KEY, WRONG_SECRET_ACCESS_KEY_VAL)
    config.set(AWSPROFILE, ACCESS_KEY_ID_KEY, ACCESS_KEY_ID_VAL)
    config.set(AWSPROFILE, SECRET_ACCESS_KEY_KEY, SECRET_ACCESS_KEY_VAL)
    with open(fake_file, "w") as f:
        config.write(f)

    credentials = watchdog.credentials_file_helper(fake_file, AWSPROFILE)

    assert credentials["AccessKeyId"] == ACCESS_KEY_ID_VAL
    assert credentials["SecretAccessKey"] == SECRET_ACCESS_KEY_VAL
    assert credentials["Token"] is None
    assert "aws_session_token" in [rec.message for rec in caplog.records][0]


def test_credentials_file_helper_not_found(caplog, tmpdir):
    caplog.set_level(logging.DEBUG)
    fake_file = os.path.join(str(tmpdir), "fake_aws_config")
    tmpdir.join("fake_aws_config").write("")

    credentials = watchdog.credentials_file_helper(fake_file, AWSPROFILE)

    assert credentials["AccessKeyId"] is None
    assert credentials["SecretAccessKey"] is None
    assert credentials["Token"] is None
    assert (
        "No [%s] section found in config file" % AWSPROFILE
        in [rec.message for rec in caplog.records][0]
    )


def test_credentials_file_helper_not_found_with_awsprofile(caplog, tmpdir):
    caplog.set_level(logging.DEBUG)
    fake_file = get_fake_aws_config_file(tmpdir)
    config = get_fake_config(add_test_profile=True)

    config.set(DEFAULT_PROFILE, SECRET_ACCESS_KEY_KEY, WRONG_SECRET_ACCESS_KEY_VAL)
    config.set(AWSPROFILE, SECRET_ACCESS_KEY_KEY, SECRET_ACCESS_KEY_VAL)
    with open(fake_file, "w") as f:
        config.write(f)

    credentials = watchdog.credentials_file_helper(fake_file, awsprofile=AWSPROFILE)

    assert credentials["AccessKeyId"] is None
    assert credentials["SecretAccessKey"] is None
    assert credentials["Token"] is None
    assert (
        "aws_access_key_id or aws_secret_access_key not found"
        in [rec.message for rec in caplog.records][0]
    )


def test_get_aws_security_credentials_credentials_from_assumed_profile_botocore_not_present(
    mocker, caplog
):
    config = get_fake_config()
    mocker.patch.dict("sys.modules", {"botocore": None})

    credentials = watchdog.get_aws_security_credentials(
        config, "named_profile:test-profile", "us-east-1"
    )

    assert credentials is None
    assert (
        "Named profile credentials cannot be retrieved without botocore"
        in [rec.message for rec in caplog.records][0]
    )


def test_get_aws_security_credentials_botocore_present_get_assumed_profile_credentials(
    mocker,
):
    config = get_fake_config()

    botocore_helper_resp = {
        "AccessKeyId": ACCESS_KEY_ID_VAL,
        "SecretAccessKey": SECRET_ACCESS_KEY_VAL,
        "Token": SESSION_TOKEN_VAL,
    }
    mocker.patch(
        "watchdog.botocore_credentials_helper", return_value=botocore_helper_resp
    )

    credentials = watchdog.get_aws_security_credentials(
        config, "named_profile:test-profile", "us-east-1"
    )
    assert credentials["AccessKeyId"] == ACCESS_KEY_ID_VAL
    assert credentials["SecretAccessKey"] == SECRET_ACCESS_KEY_VAL
    assert credentials["Token"] == SESSION_TOKEN_VAL


def test_get_aws_security_credentials_webidentity(mocker):
    config = get_fake_config()
    credentials_source = "webidentity:" + ",".join([ROLE_ARN, WEB_IDENTITY_TOKEN_FILE])
    mock_response = {
        "AccessKeyId": ACCESS_KEY_ID_VAL,
        "SecretAccessKey": SECRET_ACCESS_KEY_VAL,
        "Token": SESSION_TOKEN_VAL,
    }
    mocker.patch(
        "watchdog.get_aws_security_credentials_from_webidentity",
        return_value=mock_response,
    )

    credentials = watchdog.get_aws_security_credentials(
        config, credentials_source, "us-east-1"
    )

    assert credentials["AccessKeyId"] == ACCESS_KEY_ID_VAL
    assert credentials["SecretAccessKey"] == SECRET_ACCESS_KEY_VAL
    assert credentials["Token"] == SESSION_TOKEN_VAL


def test_get_aws_security_credentials_pod_identity(mocker):
    config = get_fake_config()
    token_content = "fake-token"
    creds_uri = "http://169.254.170.23/v1/credentials"
    token_file = (
        "/var/run/secrets/pods.eks.amazonaws.com/serviceaccount/eks-pod-identity-token"
    )
    credentials_source = f"podidentity:{creds_uri},{token_file}"

    response = json.dumps(
        {
            "AccessKeyId": ACCESS_KEY_ID_VAL,
            "SecretAccessKey": SECRET_ACCESS_KEY_VAL,
            "Token": SESSION_TOKEN_VAL,
        }
    )

    mocker.patch("builtins.open", mocker.mock_open(read_data=token_content))

    mocker.patch("watchdog.url_request_helper", return_value=json.loads(response))

    credentials = watchdog.get_aws_security_credentials(
        config, credentials_source, "us-east-1"
    )

    assert credentials["AccessKeyId"] == ACCESS_KEY_ID_VAL
    assert credentials["SecretAccessKey"] == SECRET_ACCESS_KEY_VAL
    assert credentials["Token"] == SESSION_TOKEN_VAL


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
    # Exercises the REAL watchdog get_aws_security_credentials_from_webidentity STS path,
    # mocking only the token-file open and the url_request_helper I/O boundary.
    config = get_fake_config_with_dns_suffix("amazonaws.com")
    token_content = "FAKE_WEB_IDENTITY_JWT"

    mocker.patch("builtins.open", mocker.mock_open(read_data=token_content))
    url_request_mock = mocker.patch(
        "watchdog.url_request_helper",
        return_value=_well_formed_webidentity_response(),
    )

    credentials = watchdog.get_aws_security_credentials_from_webidentity(
        config, ROLE_ARN, WEB_IDENTITY_TOKEN_FILE, "us-east-1"
    )

    requested_url = url_request_mock.call_args[0][1]
    parsed = urlparse(requested_url)
    assert parsed.scheme == "https"
    assert parsed.netloc == "sts.us-east-1.amazonaws.com"
    assert parsed.path == "/"
    query = parse_qs(parsed.query)
    assert query["Action"] == ["AssumeRoleWithWebIdentity"]
    assert query["Version"] == ["2011-06-15"]
    assert query["RoleArn"] == [ROLE_ARN]
    assert query["RoleSessionName"] == ["efs-mount-helper"]
    assert query["WebIdentityToken"] == [token_content]
    assert url_request_mock.call_args[1]["headers"] == {"Accept": "application/json"}

    assert credentials["AccessKeyId"] == ACCESS_KEY_ID_VAL
    assert credentials["SecretAccessKey"] == SECRET_ACCESS_KEY_VAL
    assert credentials["Token"] == SESSION_TOKEN_VAL


def test_get_aws_security_credentials_from_webidentity_real_normalizes_epoch_expiration(
    mocker,
):
    # STS JSON returns Expiration as epoch seconds; value captured from a real response.
    config = get_fake_config_with_dns_suffix("amazonaws.com")
    response = _well_formed_webidentity_response()
    response["AssumeRoleWithWebIdentityResponse"]["AssumeRoleWithWebIdentityResult"][
        "Credentials"
    ]["Expiration"] = 1794443502.0
    mocker.patch("builtins.open", mocker.mock_open(read_data="FAKE_JWT"))
    mocker.patch("watchdog.url_request_helper", return_value=response)

    credentials = watchdog.get_aws_security_credentials_from_webidentity(
        config, ROLE_ARN, WEB_IDENTITY_TOKEN_FILE, "us-east-1"
    )

    assert credentials["Expiration"] == "2026-11-12T00:31:42Z"
    assert watchdog.parse_credentials_expiration(credentials["Expiration"]) is not None


def test_normalize_sts_credentials_expiration_warns_on_conversion_failure(caplog):
    with caplog.at_level(logging.WARNING):
        assert watchdog.normalize_sts_credentials_expiration(1e20) is None

    assert len(caplog.records) == 1
    assert 'Could not convert STS credential expiration "1e+20"' in caplog.text


def test_normalize_sts_credentials_expiration_converts_without_warning(caplog):
    with caplog.at_level(logging.WARNING):
        watchdog.normalize_sts_credentials_expiration(1794443502.0)

    assert caplog.records == []


def test_get_aws_security_credentials_from_webidentity_real_no_response_returns_none(
    mocker,
):
    # When STS returns nothing, the watchdog path returns None (it logs, does not fatal).
    config = get_fake_config_with_dns_suffix("amazonaws.com")

    mocker.patch("builtins.open", mocker.mock_open(read_data="FAKE_JWT"))
    mocker.patch("watchdog.url_request_helper", return_value=None)

    credentials = watchdog.get_aws_security_credentials_from_webidentity(
        config, ROLE_ARN, WEB_IDENTITY_TOKEN_FILE, "us-east-1"
    )

    assert credentials is None


def test_get_aws_security_credentials_from_webidentity_real_incomplete_creds_returns_none(
    mocker,
):
    # Malformed response (missing SessionToken) returns None.
    config = get_fake_config_with_dns_suffix("amazonaws.com")

    mocker.patch("builtins.open", mocker.mock_open(read_data="FAKE_JWT"))
    mocker.patch(
        "watchdog.url_request_helper",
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

    credentials = watchdog.get_aws_security_credentials_from_webidentity(
        config, ROLE_ARN, WEB_IDENTITY_TOKEN_FILE, "us-east-1"
    )

    assert credentials is None


def test_get_sts_endpoint_url_standard_region():
    config = get_fake_config_with_dns_suffix("amazonaws.com")
    assert (
        watchdog.get_sts_endpoint_url(config, "us-east-1")
        == "https://sts.us-east-1.amazonaws.com/"
    )


def test_get_sts_endpoint_url_remaps_on_aws():
    # An S3 Files "on.aws" dns_name_suffix must map to the STS "amazonaws.com" domain.
    config = get_fake_config_with_dns_suffix("on.aws")
    assert (
        watchdog.get_sts_endpoint_url(config, "us-east-1")
        == "https://sts.us-east-1.amazonaws.com/"
    )


def test_get_sts_endpoint_url_remaps_on_amazonwebservices_cn():
    # The China "on.amazonwebservices.com.cn" suffix must map to "amazonaws.com.cn".
    config = get_fake_config_with_dns_suffix("on.amazonwebservices.com.cn")
    assert (
        watchdog.get_sts_endpoint_url(config, "cn-north-1")
        == "https://sts.cn-north-1.amazonaws.com.cn/"
    )


class StsEndpointChoiceCase(NamedTuple):
    region: str
    use_fips_endpoint: Optional[bool]
    fips_mode_enabled: bool
    expected_url: str


# use_fips_endpoint is the mount's recorded choice and overrides the watchdog's own
# config; None (no recorded choice) falls back to that config.
STS_ENDPOINT_CHOICE_CASES: list[StsEndpointChoiceCase] = [
    StsEndpointChoiceCase(
        region="us-east-2",
        use_fips_endpoint=True,
        fips_mode_enabled=False,
        expected_url="https://sts-fips.us-east-2.amazonaws.com/",
    ),
    StsEndpointChoiceCase(
        region="us-east-2",
        use_fips_endpoint=False,
        fips_mode_enabled=True,
        expected_url="https://sts.us-east-2.amazonaws.com/",
    ),
    StsEndpointChoiceCase(
        region="us-east-2",
        use_fips_endpoint=None,
        fips_mode_enabled=True,
        expected_url="https://sts-fips.us-east-2.amazonaws.com/",
    ),
    StsEndpointChoiceCase(
        region="us-east-2",
        use_fips_endpoint=None,
        fips_mode_enabled=False,
        expected_url="https://sts.us-east-2.amazonaws.com/",
    ),
    StsEndpointChoiceCase(
        region="us-gov-west-1",
        use_fips_endpoint=True,
        fips_mode_enabled=False,
        expected_url="https://sts.us-gov-west-1.amazonaws.com/",
    ),
    # A region with no FIPS endpoints gets the standard host, as the mount helper does.
    StsEndpointChoiceCase(
        region="eu-west-2",
        use_fips_endpoint=True,
        fips_mode_enabled=False,
        expected_url="https://sts.eu-west-2.amazonaws.com/",
    ),
    StsEndpointChoiceCase(
        region="eu-west-2",
        use_fips_endpoint=None,
        fips_mode_enabled=True,
        expected_url="https://sts.eu-west-2.amazonaws.com/",
    ),
]


def get_fake_config_with_fips_mode(fips_mode_enabled: bool) -> ConfigParser:
    config: ConfigParser = get_fake_config_with_dns_suffix("amazonaws.com")
    config.set(
        section="mount",
        option="fips_mode_enabled",
        value=str(fips_mode_enabled).lower(),
    )
    return config


@pytest.mark.parametrize(
    argnames="case",
    argvalues=STS_ENDPOINT_CHOICE_CASES,
)
def test_get_sts_endpoint_url_fips_choice(case: StsEndpointChoiceCase) -> None:
    config: ConfigParser = get_fake_config_with_fips_mode(case.fips_mode_enabled)
    assert (
        watchdog.get_sts_endpoint_url(
            config=config,
            region=case.region,
            use_fips_endpoint=case.use_fips_endpoint,
        )
        == case.expected_url
    )


def test_get_sts_endpoint_url_falls_back_to_fips_endpoint_env(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv(
        name=watchdog.AWS_FIPS_ENDPOINT_CONFIG_ENV,
        value="true",
    )
    config: ConfigParser = get_fake_config_with_fips_mode(False)
    assert (
        watchdog.get_sts_endpoint_url(
            config=config,
            region="us-east-2",
        )
        == "https://sts-fips.us-east-2.amazonaws.com/"
    )


def test_get_aws_security_credentials_webidentity_calls_sts_fips_endpoint(
    mocker,
) -> None:
    # The mount's recorded choice reaches the AssumeRoleWithWebIdentity request.
    mocker.patch(
        target="builtins.open",
        new=mocker.mock_open(read_data="FAKE_JWT"),
    )
    url_request_mock = mocker.patch(
        target="watchdog.url_request_helper",
        return_value=None,
    )

    watchdog.get_aws_security_credentials(
        config=get_fake_config_with_fips_mode(False),
        credentials_source=f"webidentity:{ROLE_ARN},{WEB_IDENTITY_TOKEN_FILE}",
        region="us-east-2",
        use_fips_endpoint=True,
    )

    requested_url: str = url_request_mock.call_args.args[1]
    assert urlparse(requested_url).netloc == "sts-fips.us-east-2.amazonaws.com"


def test_get_aws_security_credentials_webidentity_malformed_source_returns_none(
    mocker,
) -> None:
    # A state file whose webidentity value is not "<role arn>,<token file>" yields no
    # credentials and no STS call.
    url_request_mock = mocker.patch(target="watchdog.url_request_helper")

    credentials: Optional[dict[str, object]] = watchdog.get_aws_security_credentials(
        config=get_fake_config_with_fips_mode(False),
        credentials_source=f"webidentity:{ROLE_ARN}",
        region="us-east-2",
    )

    assert credentials is None
    url_request_mock.assert_not_called()


@pytest.mark.parametrize(
    argnames="name",
    argvalues=[
        "STS_ENDPOINT_URL_FORMAT",
        "STS_HOST",
        "STS_FIPS_HOST",
        "GOVCLOUD_REGION_PREFIX",
        "FIPS_REGION_PREFIXES",
        "AWS_FIPS_ENDPOINT_CONFIG_ENV",
        "USE_FIPS_ENDPOINT_STATE_KEY",
    ],
)
def test_watchdog_sts_constants_match_efs_utils_common(name: str) -> None:
    # The watchdog holds copies by value; a mismatched state key silently drops the
    # mount's recorded FIPS choice.
    assert getattr(watchdog, name) == getattr(constants, name)


def test_get_aws_security_credentials_pod_identity_token_invalid_characters_returns_none(
    mocker,
):
    # A token containing \r/\n is rejected (returns None) without reaching url_request_helper.
    config = get_fake_config()
    value = f"{POD_IDENTITY_CREDS_URI},{POD_IDENTITY_TOKEN_FILE}"

    # .strip() removes leading/trailing whitespace, so embed the newline internally.
    mocker.patch("builtins.open", mocker.mock_open(read_data="bad\ntoken"))
    url_request_mock = mocker.patch("watchdog.url_request_helper")

    credentials = watchdog.get_aws_security_credentials_from_pod_identity(config, value)

    assert credentials is None
    url_request_mock.assert_not_called()


def test_get_aws_security_credentials_pod_identity_incomplete_response_returns_none(
    mocker,
):
    # A response missing required credential keys returns None.
    config = get_fake_config()
    value = f"{POD_IDENTITY_CREDS_URI},{POD_IDENTITY_TOKEN_FILE}"

    mocker.patch("builtins.open", mocker.mock_open(read_data="fake-token"))
    mocker.patch(
        "watchdog.url_request_helper",
        return_value={"AccessKeyId": ACCESS_KEY_ID_VAL},
    )

    credentials = watchdog.get_aws_security_credentials_from_pod_identity(config, value)

    assert credentials is None


def test_get_aws_security_credentials_pod_identity_empty_response_returns_none(mocker):
    # Empty response (None) returns None.
    config = get_fake_config()
    value = f"{POD_IDENTITY_CREDS_URI},{POD_IDENTITY_TOKEN_FILE}"

    mocker.patch("builtins.open", mocker.mock_open(read_data="fake-token"))
    mocker.patch("watchdog.url_request_helper", return_value=None)

    credentials = watchdog.get_aws_security_credentials_from_pod_identity(config, value)

    assert credentials is None
