#!/usr/bin/env python3
#
# Copyright 2017-2018 Amazon.com, Inc. and its affiliates. All Rights Reserved.
#
# Licensed under the MIT License. See the LICENSE accompanying this file
# for the specific language governing permissions and limitations under
# the License.
#

import base64
import ctypes
import errno
import fcntl
import hashlib
import hmac
import json
import logging
import logging.handlers
import os
import platform
import pwd
import re
import shutil
import signal
import socket
import stat
import struct
import subprocess
import sys
import threading
import time
from collections import namedtuple
from contextlib import contextmanager
from datetime import datetime, timedelta, timezone
from logging.handlers import RotatingFileHandler
from signal import SIGHUP, SIGKILL, SIGTERM
from typing import Optional

try:
    from configparser import ConfigParser, NoOptionError, NoSectionError
except ImportError:
    import ConfigParser
    from ConfigParser import NoOptionError, NoSectionError

try:
    from urllib.parse import quote_plus
except ImportError:
    from urllib import quote_plus

try:
    from urllib.error import HTTPError, URLError
    from urllib.parse import urlencode
    from urllib.request import Request, urlopen
except ImportError:
    from urllib import urlencode

    from urllib2 import HTTPError, HTTPHandler, Request, URLError, build_opener, urlopen


AMAZON_LINUX_2_RELEASE_ID = "Amazon Linux release 2 (Karoo)"
AMAZON_LINUX_2_PRETTY_NAME = "Amazon Linux 2"
AMAZON_LINUX_2_RELEASE_VERSIONS = [
    AMAZON_LINUX_2_RELEASE_ID,
    AMAZON_LINUX_2_PRETTY_NAME,
]
VERSION = "4.0.1"
SERVICE = "elasticfilesystem"
FS_PREFIX = "fs-"

CONFIG_FILE = "/etc/amazon/efs/efs-utils.conf"
CONFIG_SECTION = "mount-watchdog"
MOUNT_CONFIG_SECTION = "mount"
CLIENT_INFO_SECTION = "client-info"
CLIENT_SOURCE_STR_LEN_LIMIT = 100
DISABLE_FETCH_EC2_METADATA_TOKEN_ITEM = "disable_fetch_ec2_metadata_token"
URL_REQUEST_TIMEOUT_ITEM = "url_request_timeout_sec"
DEFAULT_UNKNOWN_VALUE = "unknown"
DEFAULT_MACOS_VALUE = "macos"
# 50ms - sleep interval for lock file retry
DEFAULT_TIMEOUT = 0.05
# 1 second - default timeout for URL requests (configurable via url_request_timeout_sec)
DEFAULT_URL_REQUEST_TIMEOUT_SEC = 1

LOG_DIR = "/var/log/amazon/efs"
LOG_FILE = "mount-watchdog.log"

STATE_FILE_DIR = "/var/run/efs"
STUNNEL_PID_FILE = "stunnel.pid"

DEFAULT_NFS_PORT = "2049"
EFS_SERVICE_NAME = "elasticfilesystem"
PRIVATE_KEY_FILE = "/etc/amazon/efs/privateKey.pem"
DEFAULT_REFRESH_SELF_SIGNED_CERT_INTERVAL_MIN = 60
# Refresh the certificate this many minutes before the credential (or the cert's own NOT_AFTER) expires.
CERT_EXPIRATION_SAFETY_MARGIN_MIN = 5
DEFAULT_STUNNEL_HEALTH_CHECK_INTERVAL_MIN = 5
DEFAULT_STUNNEL_HEALTH_CHECK_TIMEOUT_SEC = 30
NOT_BEFORE_MINS = 15
NOT_AFTER_HOURS = 3
DATE_ONLY_FORMAT = "%Y%m%d"
SIGV4_DATETIME_FORMAT = "%Y%m%dT%H%M%SZ"
CERT_DATETIME_FORMAT = "%y%m%d%H%M%SZ"
CREDENTIALS_EXPIRATION_DATETIME_FORMAT = "%Y-%m-%dT%H:%M:%SZ"

AWS_CREDENTIALS_FILES = {
    "credentials": os.path.expanduser(
        os.path.join("~" + pwd.getpwuid(os.getuid()).pw_name, ".aws", "credentials")
    ),
    "config": os.path.expanduser(
        os.path.join("~" + pwd.getpwuid(os.getuid()).pw_name, ".aws", "config")
    ),
}

CA_CONFIG_BODY = """dir = %s
RANDFILE = $dir/database/.rand

[ ca ]
default_ca = local_ca

[ local_ca ]
database = $dir/database/index.txt
serial = $dir/database/serial
private_key = %s
cert = $dir/certificate.pem
new_certs_dir = $dir/certs
default_md = sha256
preserve = no
policy = efsPolicy
x509_extensions = v3_ca

[ efsPolicy ]
CN = supplied

[ req ]
prompt = no
distinguished_name = req_distinguished_name

[ req_distinguished_name ]
CN = %s

%s

%s

%s
"""

# SigV4 Auth
ALGORITHM = "AWS4-HMAC-SHA256"
AWS4_REQUEST = "aws4_request"

HTTP_REQUEST_METHOD = "GET"
CANONICAL_URI = "/"
CANONICAL_HEADERS_DICT = {"host": "%s"}
CANONICAL_HEADERS = "\n".join(
    ["%s:%s" % (k, v) for k, v in sorted(CANONICAL_HEADERS_DICT.items())]
)
SIGNED_HEADERS = ";".join(CANONICAL_HEADERS_DICT.keys())
REQUEST_PAYLOAD = ""

AP_ID_RE = re.compile("^(?:fsap)-[0-9a-f]{17}$")

# Credential-provider values must match the STS credential grammar exactly: one
# line, no whitespace or control characters.
# accessKeyId follows the STS Credentials.AccessKeyId grammar: length 16-128,
# pattern [\w] = [A-Za-z0-9_]. sessionToken is base64/base64url with no fixed
# size (STS: "make no assumptions about the maximum size").
ACCESS_KEY_ID_RE = re.compile(r"\A[A-Za-z0-9_]{16,128}\Z")
SESSION_TOKEN_RE = re.compile(r"\A[A-Za-z0-9+/=_-]+\Z")

ECS_TASK_METADATA_API = "http://169.254.170.2"
STS_ENDPOINT_URL_FORMAT: str = "https://{host}.{region}.{dns_name_suffix}/"
# Local copies of efs_utils_common.constants values; the installed watchdog is
# standalone and cannot import efs_utils_common.
STS_HOST: str = "sts"
STS_FIPS_HOST: str = "sts-fips"
GOVCLOUD_REGION_PREFIX: str = "us-gov-"
# The annotation is a string: a module-level annotation is evaluated at import time, and
# tuple[...] is not subscriptable before Python 3.9.
FIPS_REGION_PREFIXES: "tuple[str, ...]" = (
    "us-",
    "ca-",
)
AWS_FIPS_ENDPOINT_CONFIG_ENV: str = "AWS_USE_FIPS_ENDPOINT"
# Written by the mount helper; kept in sync by value.
USE_FIPS_ENDPOINT_STATE_KEY: str = "useFipsEndpoint"
INSTANCE_IAM_URL = "http://169.254.169.254/latest/meta-data/iam/security-credentials/"
INSTANCE_METADATA_TOKEN_URL = "http://169.254.169.254/latest/api/token"
SECURITY_CREDS_ECS_URI_HELP_URL = (
    "https://docs.aws.amazon.com/AmazonECS/latest/developerguide/task-iam-roles.html"
)
SECURITY_CREDS_WEBIDENTITY_HELP_URL = "https://docs.aws.amazon.com/eks/latest/userguide/iam-roles-for-service-accounts.html"
SECURITY_CREDS_IAM_ROLE_HELP_URL = (
    "https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/iam-roles-for-amazon-ec2.html"
)
NAMED_PROFILE_HELP_URL = (
    "https://docs.aws.amazon.com/cli/latest/userguide/cli-configure-profiles.html"
)
CONFIG_FILE_SETTINGS_HELP_URL = (
    "https://docs.aws.amazon.com/cli/latest/userguide/cli-configure-files.html"
    "#cli-configure-files-settings"
)

Mount = namedtuple(
    "Mount", ["server", "mountpoint", "type", "options", "freq", "passno"]
)

NFSSTAT_TIMEOUT = 5

# Bounds the `ps` call used to look up a process name on macOS and FreeBSD.
PROCESS_NAME_TIMEOUT_SEC = 5

PROC_STAT_PATH_FORMAT = "/proc/%s/stat"

# Run states from /proc/<pid>/stat field 3 that mean the process has exited but is
# still listed. Z is the one that occurs: a zombie keeps its name until reaped.
DEAD_RUN_STATES = (b"Z", b"X", b"x")

# Max time for a spawned child to reach exec.
SPAWN_TIMEOUT_SEC = 60

SPAWN_KILL_REAP_TIMEOUT_SEC = 5

OPENSSL_TIMEOUT_SEC = 60

# Unmount difference time in seconds
UNMOUNT_DIFF_TIME = 30

# Default unmount count for consistency
DEFAULT_UNMOUNT_COUNT_FOR_CONSISTENCY = 5

# One line per kernel NFS client: "NV SERVER PORT USE HOSTNAME", address and port in hex.
NFS_CLIENTS_PROC_FILE = "/proc/fs/nfsfs/servers"
LOCALHOST_HEX_ADDR = "7f000001"
# The kernel drops an NFS client from NFS_CLIENTS_PROC_FILE before it sends the client's
# DESTROY_SESSION and DESTROY_CLIENTID, so a tunnel is kept this long after its client is gone
# for those to reach the server.
KERNEL_NFS_CLIENT_SETTLE_SEC = 5
# After the unmount grace period, keep the tunnel while the kernel still has an NFS client on its
# port, for at most this many seconds, so the client's DESTROY_SESSION and DESTROY_CLIENTID can
# reach the server. 0, the default, disables the wait.
KERNEL_NFS_CLIENT_TEARDOWN_MAX_WAIT_ITEM = "kernel_nfs_client_teardown_max_wait_sec"
DEFAULT_KERNEL_NFS_CLIENT_TEARDOWN_MAX_WAIT_SEC = 0
# State file keys: when the watchdog first saw no kernel NFS client on the mount's port, and
# whether it logged that it keeps the tunnel past the grace period.
KERNEL_NFS_CLIENT_GONE_TIME = "kernel_nfs_client_gone_time"
KERNEL_NFS_CLIENT_WAIT_LOGGED = "kernel_nfs_client_wait_logged"
# State file key: whether the watchdog logged that it refused to restart the tunnel because its
# port is in use by another process. Cleared when a restart succeeds.
TLS_PORT_UNAVAILABLE_LOGGED = "tls_port_unavailable_logged"

MAC_OS_PLATFORM_LIST = ["darwin"]
SYSTEM_RELEASE_PATH = "/etc/system-release"
OS_RELEASE_PATH = "/etc/os-release"
STUNNEL_INSTALLATION_MESSAGE = "Please install it following the instructions at: https://docs.aws.amazon.com/efs/latest/ug/using-amazon-efs-utils.html#upgrading-stunnel"
EFS_PROXY_INSTALLATION_MESSAGE = "Please install it by reinstalling amazon-efs-utils"

EFS_PROXY_BIN = "efs-proxy"

# Local copy of efs_utils_common.constants.EFS_PROXY_WORKER_THREADS_OPTION; the
# installed watchdog is standalone and cannot import efs_utils_common.
EFS_PROXY_WORKER_THREADS_OPTION = "--worker-threads"

# Local copies of efs_utils_common.constants.EFS_PROXY_LISTEN_FD_OPTION and
# efs_utils_common.network_utils.TUNNEL_LISTEN_ADDRESS.
EFS_PROXY_LISTEN_FD_OPTION = "--listen-fd"
TUNNEL_LISTEN_ADDRESS = "127.0.0.1"

OPTIMIZE_READAHEAD_ITEM = "optimize_readahead"
DEFAULT_NFS_MAX_READAHEAD_MULTIPLIER = 15
NFS_READAHEAD_CONFIG_PATH_FORMAT = "/sys/class/bdi/%s:%s/read_ahead_kb"
NFS_READAHEAD_OPTIMIZE_LINUX_KERNEL_MIN_VERSION = [5, 4]
DEFAULT_RSIZE = 1048576


def fatal_error(user_message, log_message=None):
    if log_message is None:
        log_message = user_message

    sys.stderr.write("%s\n" % user_message)
    logging.error(log_message)
    sys.exit(1)


def get_aws_security_credentials(
    config: ConfigParser,
    credentials_source: str,
    region: str,
    use_fips_endpoint: Optional[bool] = None,
) -> "Optional[dict[str, object]]":
    """
    Lookup AWS security credentials (access key ID and secret access key). Adapted credentials provider chain from:
    https://boto3.amazonaws.com/v1/documentation/api/latest/guide/configuration.html and
    https://docs.aws.amazon.com/sdk-for-java/v1/developer-guide/credentials.html

    use_fips_endpoint is the mount's recorded FIPS choice for a webidentity source; see
    get_sts_endpoint_url.
    """
    method, value = credentials_source.split(":", 1)

    if method == "credentials":
        return get_aws_security_credentials_from_file("credentials", value)
    elif method == "named_profile":
        return get_aws_security_credentials_from_assumed_profile(value)
    elif method == "config":
        return get_aws_security_credentials_from_file("config", value)
    elif method == "ecs":
        return get_aws_security_credentials_from_ecs(config, value)
    elif method == "podidentity":
        return get_aws_security_credentials_from_pod_identity(config, value)
    elif method == "webidentity":
        role_arn: str
        token_file: str
        try:
            role_arn, token_file = value.split(",")
        except ValueError:
            logging.error(
                'Improper webidentity credentials source "%s" found from mount state file',
                credentials_source,
            )
            return None
        return get_aws_security_credentials_from_webidentity(
            config=config,
            role_arn=role_arn,
            token_file=token_file,
            region=region,
            use_fips_endpoint=use_fips_endpoint,
        )
    elif method == "metadata":
        return get_aws_security_credentials_from_instance_metadata(config)
    else:
        logging.error(
            'Improper credentials source string "%s" found from mount state file',
            credentials_source,
        )
        return None


def get_boolean_config_item_value(
    config, config_section, config_item, default_value, emit_warning_message=False
):
    warning_message = None
    if not config.has_section(config_section):
        warning_message = (
            "Warning: config file does not have section %s." % config_section
        )
    elif not config.has_option(config_section, config_item):
        warning_message = (
            "Warning: config file does not have %s item in section %s."
            % (config_item, config_section)
        )

    if warning_message:
        if emit_warning_message:
            sys.stdout.write(
                "%s. You should be able to find a new config file in the same folder as current config file %s. "
                "Consider update the new config file to latest config file. Use the default value [%s = %s]."
                % (warning_message, CONFIG_FILE, config_item, default_value)
            )
        return default_value
    return config.getboolean(config_section, config_item)


def fetch_ec2_metadata_token_disabled(config):
    return get_boolean_config_item_value(
        config,
        MOUNT_CONFIG_SECTION,
        DISABLE_FETCH_EC2_METADATA_TOKEN_ITEM,
        default_value=False,
    )


def get_url_request_timeout(config):
    """Read the URL request timeout from config, falling back to DEFAULT_URL_REQUEST_TIMEOUT_SEC.

    This is a local copy for watchdog since it cannot import from efs_utils_common.
    """
    try:
        timeout = config.getfloat(MOUNT_CONFIG_SECTION, URL_REQUEST_TIMEOUT_ITEM)
        if timeout <= 0:
            logging.warning(
                "Invalid value for '%s' in config section [%s]: %s "
                "(must be positive), falling back to %ss",
                URL_REQUEST_TIMEOUT_ITEM,
                MOUNT_CONFIG_SECTION,
                timeout,
                DEFAULT_URL_REQUEST_TIMEOUT_SEC,
            )
            return DEFAULT_URL_REQUEST_TIMEOUT_SEC
        if timeout != DEFAULT_URL_REQUEST_TIMEOUT_SEC:
            logging.debug(
                "Using configured %s=%s from section [%s]",
                URL_REQUEST_TIMEOUT_ITEM,
                timeout,
                MOUNT_CONFIG_SECTION,
            )
        return timeout
    except (NoOptionError, NoSectionError):
        return DEFAULT_URL_REQUEST_TIMEOUT_SEC
    except ValueError:
        logging.warning(
            "Invalid (non-numeric) value for '%s' in config section [%s], "
            "falling back to %ss",
            URL_REQUEST_TIMEOUT_ITEM,
            MOUNT_CONFIG_SECTION,
            DEFAULT_URL_REQUEST_TIMEOUT_SEC,
        )
        return DEFAULT_URL_REQUEST_TIMEOUT_SEC


def get_aws_ec2_metadata_token(timeout=DEFAULT_URL_REQUEST_TIMEOUT_SEC):
    # Normally the session token is fetched within 10ms, setting a timeout of 1s here to abort the request
    # and return None if the token has not returned within the timeout. This is configurable via
    # 'url_request_timeout_sec' in efs-utils.conf.
    try:
        opener = build_opener(HTTPHandler)
        request = Request(INSTANCE_METADATA_TOKEN_URL)
        request.add_header("X-aws-ec2-metadata-token-ttl-seconds", "21600")
        request.get_method = lambda: "PUT"
        try:
            res = opener.open(request, timeout=timeout)
            return res.read()
        except socket.timeout:
            exception_message = "Timeout when getting the aws ec2 metadata token"
        except HTTPError as e:
            exception_message = "Failed to fetch token due to %s" % e
        except Exception as e:
            exception_message = (
                "Unknown error when fetching aws ec2 metadata token, %s" % e
            )
        logging.debug(exception_message)
        return None
    except NameError:
        headers = {"X-aws-ec2-metadata-token-ttl-seconds": "21600"}
        req = Request(INSTANCE_METADATA_TOKEN_URL, headers=headers, method="PUT")
        try:
            res = urlopen(req, timeout=timeout)
            return res.read()
        except socket.timeout:
            exception_message = "Timeout when getting the aws ec2 metadata token"
        except HTTPError as e:
            exception_message = "Failed to fetch token due to %s" % e
        except Exception as e:
            exception_message = (
                "Unknown error when fetching aws ec2 metadata token, %s" % e
            )
        logging.debug(exception_message)
        return None


def get_aws_security_credentials_from_file(file_name, awsprofile):
    # attempt to lookup AWS security credentials in AWS credentials file (~/.aws/credentials) and configs file (~/.aws/config)
    file_path = AWS_CREDENTIALS_FILES.get(file_name)
    if file_path and os.path.exists(file_path):
        credentials = credentials_file_helper(file_path, awsprofile)
        if credentials["AccessKeyId"]:
            return credentials

    logging.error(
        "AWS security credentials not found in %s under named profile [%s]",
        file_path,
        awsprofile,
    )
    return None


def get_aws_security_credentials_from_assumed_profile(awsprofile):
    credentials = botocore_credentials_helper(awsprofile)
    if credentials["AccessKeyId"]:
        return credentials

    logging.error(
        "AWS security credentials not found via assuming named profile [%s] using botocore",
        awsprofile,
    )
    return None


def botocore_credentials_helper(awsprofile):
    credentials = {"AccessKeyId": None, "SecretAccessKey": None, "Token": None}

    try:
        import botocore.session
        from botocore.exceptions import ProfileNotFound
    except ImportError:
        logging.error(
            "Named profile credentials cannot be retrieved without botocore, please install botocore first."
        )
        return credentials

    session = botocore.session.get_session()
    session.set_config_variable("profile", awsprofile)

    try:
        creds_object = session.get_credentials()
        frozen_credentials = creds_object.get_frozen_credentials()
    except ProfileNotFound as e:
        logging.error(
            "%s, please add the [profile %s] section in the aws config file following %s and %s."
            % (e, awsprofile, NAMED_PROFILE_HELP_URL, CONFIG_FILE_SETTINGS_HELP_URL)
        )
        return credentials

    credentials["AccessKeyId"] = frozen_credentials.access_key
    credentials["SecretAccessKey"] = frozen_credentials.secret_key
    credentials["Token"] = frozen_credentials.token
    # Surface the expiration for temporary (assumed-role/session) profiles so refresh schedules
    # ahead of it. botocore exposes it only via the private _expiry_time; static profiles have none.
    expiry_time = getattr(creds_object, "_expiry_time", None)
    if isinstance(expiry_time, datetime):
        credentials["Expiration"] = expiry_time.strftime(
            CREDENTIALS_EXPIRATION_DATETIME_FORMAT
        )
    return credentials


def get_aws_security_credentials_from_ecs(config, uri):
    # through ECS security credentials uri found in AWS_CONTAINER_CREDENTIALS_RELATIVE_URI environment variable
    dict_keys = ["AccessKeyId", "SecretAccessKey", "Token"]
    ecs_uri = ECS_TASK_METADATA_API + uri
    ecs_unsuccessful_resp = (
        "Unsuccessful retrieval of AWS security credentials at %s." % ecs_uri
    )
    ecs_url_error_msg = (
        "Unable to reach %s to retrieve AWS security credentials. See %s for more info."
        % (ecs_uri, SECURITY_CREDS_ECS_URI_HELP_URL)
    )
    ecs_security_dict = url_request_helper(
        config, ecs_uri, ecs_unsuccessful_resp, ecs_url_error_msg
    )

    if ecs_security_dict and all(k in ecs_security_dict for k in dict_keys):
        return ecs_security_dict

    return None


def get_aws_security_credentials_from_pod_identity(config, value):
    dict_keys = ["AccessKeyId", "SecretAccessKey", "Token"]

    try:
        creds_uri, token_file = value.split(",")
    except ValueError:
        logging.info("Invalid Aws Container Auth token URI format")
        return None

    try:
        with open(token_file, "r") as f:
            token = f.read().strip()
            if "\r" in token or "\n" in token:
                logging.error("AWS Container Auth Token contains invalid characters")
                return None
    except Exception as e:
        logging.error("Error reading token file %s: %s", token_file, e)
        return None

    unsuccessful_resp = (
        f"Unsuccessful retrieval of AWS security credentials at {creds_uri}"
    )
    url_error_msg = f"Unable to reach {creds_uri} to retrieve AWS security credentials"

    pod_identity_security_dict = url_request_helper(
        config,
        creds_uri,
        unsuccessful_resp,
        url_error_msg,
        headers={"Authorization": token},
    )

    if pod_identity_security_dict and all(
        k in pod_identity_security_dict for k in dict_keys
    ):
        return pod_identity_security_dict

    return None


def normalize_sts_credentials_expiration(expiration):
    """Return an STS "Expiration" as ISO-8601, or None if it cannot be converted.

    STS JSON responses encode timestamps as epoch seconds (e.g. 1794443502.0), not ISO-8601.
    """
    if isinstance(expiration, bool) or not isinstance(expiration, (int, float)):
        return expiration
    try:
        return datetime.fromtimestamp(expiration, timezone.utc).strftime(
            CREDENTIALS_EXPIRATION_DATETIME_FORMAT
        )
    except (OverflowError, OSError, ValueError) as e:
        logging.warning(
            'Could not convert STS credential expiration "%s" to ISO-8601 (%s); certificate '
            "refresh will fall back to the fixed interval",
            expiration,
            e,
        )
        return None


def get_aws_security_credentials_from_webidentity(
    config: ConfigParser,
    role_arn: str,
    token_file: str,
    region: str,
    use_fips_endpoint: Optional[bool] = None,
) -> "Optional[dict[str, object]]":
    """Assume role_arn with the web identity token in token_file through STS.

    use_fips_endpoint is the mount's recorded FIPS choice; see get_sts_endpoint_url.
    """
    try:
        with open(token_file, "r") as f:
            token = f.read()
    except Exception as e:
        logging.error("Error reading token file %s: %s", token_file, e)
        return None

    sts_endpoint_url = get_sts_endpoint_url(
        config=config,
        region=region,
        use_fips_endpoint=use_fips_endpoint,
    )
    webidentity_url = (
        sts_endpoint_url
        + "?"
        + urlencode(
            {
                "Version": "2011-06-15",
                "Action": "AssumeRoleWithWebIdentity",
                "RoleArn": role_arn,
                "RoleSessionName": "efs-mount-helper",
                "WebIdentityToken": token,
            }
        )
    )

    unsuccessful_resp = (
        "Unsuccessful retrieval of AWS security credentials at %s." % sts_endpoint_url
    )
    url_error_msg = (
        "Unable to reach %s to retrieve AWS security credentials. See %s for more info."
        % (sts_endpoint_url, SECURITY_CREDS_WEBIDENTITY_HELP_URL)
    )
    resp = url_request_helper(
        config,
        webidentity_url,
        unsuccessful_resp,
        url_error_msg,
        headers={"Accept": "application/json"},
    )

    if resp:
        creds = (
            resp.get("AssumeRoleWithWebIdentityResponse", {})
            .get("AssumeRoleWithWebIdentityResult", {})
            .get("Credentials", {})
        )
        if all(k in creds for k in ["AccessKeyId", "SecretAccessKey", "SessionToken"]):
            return {
                "AccessKeyId": creds["AccessKeyId"],
                "SecretAccessKey": creds["SecretAccessKey"],
                "Token": creds["SessionToken"],
                "Expiration": normalize_sts_credentials_expiration(
                    creds.get("Expiration")
                ),
            }

    return None


def get_sts_endpoint_url(
    config: ConfigParser,
    region: str,
    use_fips_endpoint: Optional[bool] = None,
) -> str:
    """Return the regional STS endpoint URL that AssumeRoleWithWebIdentity calls.

    The host follows the rules documented on
    efs_utils_common.aws_credentials.get_sts_endpoint_url. use_fips_endpoint is the
    mount's FIPS choice, read from its state file; None means the state file records no
    choice, and get_fips_config decides.
    """
    # The dns_name_suffix from config may be an S3 Files "on.*" domain that
    # doesn't match the STS endpoint domain. Map to the correct STS domain.
    dns_name_suffix = get_dns_name_suffix(config, region)
    if dns_name_suffix == "on.aws":
        dns_name_suffix = "amazonaws.com"
    elif dns_name_suffix == "on.amazonwebservices.com.cn":
        dns_name_suffix = "amazonaws.com.cn"
    use_fips: bool = (
        get_fips_config(config) if use_fips_endpoint is None else use_fips_endpoint
    )
    host: str = (
        STS_FIPS_HOST
        if use_fips
        and has_fips_endpoints(region)
        and not region.startswith(GOVCLOUD_REGION_PREFIX)
        else STS_HOST
    )
    return STS_ENDPOINT_URL_FORMAT.format(
        host=host,
        region=region,
        dns_name_suffix=dns_name_suffix,
    )


def has_fips_endpoints(region: str) -> bool:
    """Return whether region has FIPS endpoints.

    Local copy of efs_utils_common.metadata.has_fips_endpoints; the installed watchdog is
    standalone and cannot import efs_utils_common.
    """
    return region.startswith(FIPS_REGION_PREFIXES)


def get_fips_config(config: ConfigParser) -> bool:
    """Return whether FIPS is on: AWS_USE_FIPS_ENDPOINT=true, or [mount] fips_mode_enabled.

    Local copy of efs_utils_common.metadata.get_fips_config; the installed watchdog is
    standalone and cannot import efs_utils_common.
    """
    return os.getenv(
        key=AWS_FIPS_ENDPOINT_CONFIG_ENV,
        default="False",
    ).lower() == "true" or get_boolean_config_item_value(
        config=config,
        config_section=MOUNT_CONFIG_SECTION,
        config_item="fips_mode_enabled",
        default_value=False,
    )


def get_dns_name_suffix(config, region):
    return get_mount_config(config, region, "dns_name_suffix")


def get_mount_config(config, region, config_name):
    try:
        config_section = get_mount_config_section(config, region)
        return config.get(config_section, config_name)
    except NoOptionError:
        pass

    try:
        return config.get(MOUNT_CONFIG_SECTION, config_name)
    except NoOptionError:
        fatal_error(
            f"Error retrieving config. Please set the {config_name} configuration "
            "in efs-utils.conf"
        )


def get_mount_config_section(config, region):
    region_specific_config_section = "%s.%s" % (MOUNT_CONFIG_SECTION, region)
    if config.has_section(region_specific_config_section):
        config_section = region_specific_config_section
    else:
        config_section = MOUNT_CONFIG_SECTION
    return config_section


def get_aws_security_credentials_from_instance_metadata(config):
    # through IAM role name security credentials lookup uri (after lookup for IAM role name attached to instance)
    dict_keys = ["AccessKeyId", "SecretAccessKey", "Token"]
    iam_role_unsuccessful_resp = (
        "Unsuccessful retrieval of IAM role name at %s." % INSTANCE_IAM_URL
    )
    iam_role_url_error_msg = (
        "Unable to reach %s to retrieve IAM role name. See %s for more info."
        % (INSTANCE_IAM_URL, SECURITY_CREDS_IAM_ROLE_HELP_URL)
    )
    iam_role_name = url_request_helper(
        config, INSTANCE_IAM_URL, iam_role_unsuccessful_resp, iam_role_url_error_msg
    )
    if iam_role_name:
        security_creds_lookup_url = INSTANCE_IAM_URL + iam_role_name
        unsuccessful_resp = (
            "Unsuccessful retrieval of AWS security credentials at %s."
            % security_creds_lookup_url
        )
        url_error_msg = (
            "Unable to reach %s to retrieve AWS security credentials. See %s for more info."
            % (security_creds_lookup_url, SECURITY_CREDS_IAM_ROLE_HELP_URL)
        )
        iam_security_dict = url_request_helper(
            config, security_creds_lookup_url, unsuccessful_resp, url_error_msg
        )

        if iam_security_dict and all(k in iam_security_dict for k in dict_keys):
            return iam_security_dict

    return None


def credentials_file_helper(file_path, awsprofile):
    aws_credentials_configs = read_config(file_path)
    credentials = {"AccessKeyId": None, "SecretAccessKey": None, "Token": None}

    try:
        aws_access_key_id = aws_credentials_configs.get(awsprofile, "aws_access_key_id")
        secret_access_key = aws_credentials_configs.get(
            awsprofile, "aws_secret_access_key"
        )
        session_token = aws_credentials_configs.get(awsprofile, "aws_session_token")

        credentials["AccessKeyId"] = aws_access_key_id
        credentials["SecretAccessKey"] = secret_access_key
        credentials["Token"] = session_token
    except NoOptionError as e:
        if "aws_access_key_id" in str(e) or "aws_secret_access_key" in str(e):
            logging.debug(
                "aws_access_key_id or aws_secret_access_key not found in %s under named profile [%s]",
                file_path,
                awsprofile,
            )
        if "aws_session_token" in str(e):
            logging.debug("aws_session_token not found in %s", file_path)
            credentials["AccessKeyId"] = aws_credentials_configs.get(
                awsprofile, "aws_access_key_id"
            )
            credentials["SecretAccessKey"] = aws_credentials_configs.get(
                awsprofile, "aws_secret_access_key"
            )
    except NoSectionError:
        logging.debug("No [%s] section found in config file %s", awsprofile, file_path)

    return credentials


def is_instance_metadata_url(url):
    return url.startswith("http://169.254.169.254")


def url_request_helper(config, url, unsuccessful_resp, url_error_msg, headers={}):
    try:
        req = Request(url)
        for k, v in headers.items():
            req.add_header(k, v)

        timeout = get_url_request_timeout(config)

        if not fetch_ec2_metadata_token_disabled(config) and is_instance_metadata_url(
            url
        ):
            # https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/configuring-instance-metadata-service.html
            # IMDSv1 is a request/response method to access instance metadata
            # IMDSv2 is a session-oriented method to access instance metadata
            # We expect the token retrieve will fail in bridge networking environment (e.g. container) since the default hop
            # limit for getting the token is 1. If the token retrieve does timeout, we fallback to use IMDSv1 instead
            token = get_aws_ec2_metadata_token(timeout=timeout)
            if token:
                req.add_header("X-aws-ec2-metadata-token", token)

        request_resp = urlopen(req, timeout=timeout)

        return get_resp_obj(request_resp, url, unsuccessful_resp)
    except socket.timeout:
        err_msg = "Request timeout"
    except HTTPError as e:
        # For instance enable with IMDSv2 and fetch token disabled, Unauthorized 401 error will be thrown
        if (
            e.code == 401
            and fetch_ec2_metadata_token_disabled(config)
            and is_instance_metadata_url(url)
        ):
            logging.warning(
                "Unauthorized request to instance metadata url %s, IMDSv2 is enabled on the instance, while fetching "
                "ec2 metadata token is disabled. Please set the value of config item "
                '"%s" to "false" in config file %s.'
                % (url, DISABLE_FETCH_EC2_METADATA_TOKEN_ITEM, CONFIG_FILE)
            )
        err_msg = "Unable to reach the url at %s: status=%d, reason is %s" % (
            url,
            e.code,
            e.reason,
        )
    except URLError as e:
        err_msg = "Unable to reach the url at %s, reason is %s" % (url, e.reason)

    if err_msg:
        logging.debug("%s %s", url_error_msg, err_msg)
    return None


def get_resp_obj(request_resp, url, unsuccessful_resp):
    if request_resp.getcode() != 200:
        logging.debug(
            unsuccessful_resp + " %s: ResponseCode=%d", url, request_resp.getcode()
        )
        return None

    resp_body = request_resp.read()
    resp_body_type = type(resp_body)
    try:
        if resp_body_type is str:
            resp_dict = json.loads(resp_body)
        else:
            resp_dict = json.loads(
                resp_body.decode(
                    request_resp.headers.get_content_charset() or "us-ascii"
                )
            )

        return resp_dict
    except ValueError:
        return resp_body if resp_body_type is str else resp_body.decode("utf-8")


def bootstrap_logging(config, log_dir=LOG_DIR):
    raw_level = config.get(CONFIG_SECTION, "logging_level")
    levels = {
        "debug": logging.DEBUG,
        "info": logging.INFO,
        "warning": logging.WARNING,
        "error": logging.ERROR,
        "critical": logging.CRITICAL,
    }
    level = levels.get(raw_level.lower())
    level_error = False

    if not level:
        # delay logging error about malformed log level until after logging is configured
        level_error = True
        level = logging.INFO

    max_bytes = config.getint(CONFIG_SECTION, "logging_max_bytes")
    file_count = config.getint(CONFIG_SECTION, "logging_file_count")

    handler = RotatingFileHandler(
        os.path.join(log_dir, LOG_FILE), maxBytes=max_bytes, backupCount=file_count
    )
    handler.setFormatter(
        logging.Formatter(
            fmt="%(asctime)s - %(levelname)s - %(message)s",
            datefmt="%Y-%m-%d %H:%M:%S %Z",
        )
    )

    logger = logging.getLogger()
    logger.setLevel(level)
    logger.addHandler(handler)

    if level_error:
        logging.error(
            'Malformed logging level "%s", setting logging level to %s',
            raw_level,
            level,
        )


def parse_options(options):
    opts = {}
    for o in options.split(","):
        if "=" in o:
            k, v = o.split("=")
            opts[k] = v
        else:
            opts[o] = None
    return opts


def get_file_safe_mountpoint_name(mountpoint):
    """Convert a mount path to a dot-separated, filename-safe string.

    This is a local copy of efs_utils_common.file_utils.get_file_safe_mountpoint_name().
    The watchdog cannot import from efs_utils_common due to its install location.
    Both copies must stay in sync — see https://github.com/aws/efs-utils/issues/218.
    """
    return os.path.abspath(mountpoint).replace(os.sep, ".").lstrip(".")


def get_file_safe_mountpoint(mount):
    mountpoint = get_file_safe_mountpoint_name(mount.mountpoint)

    opts = parse_options(mount.options)
    if "port" not in opts:
        if not check_if_running_on_macos():
            # /proc/mounts provides a list of all mounts in use by the system (including the mount options used).
            # In the case of tls mount: stunnel establishes a localhost port connection in order to listen on the requests,
            # and then send packets further to the server:2049. If the port is 2049 which is the default nfs port,
            # /proc/mounts will not display the port number in the options information, thus watchdog process will not treat
            # the mount as EFS mount and won't restart the killed stunnel which cause the mount hang.
            # So, tlsport=2049 is being added here by appending with the mountpoint.
            # Putting a default port 2049 to fix the Stunnel process being killed issue.
            opts["port"] = DEFAULT_NFS_PORT
        # some other localhost nfs mount not running over stunnel.
        # For MacOS, we ignore the port if the port is missing in mount options.
        else:
            return mountpoint
    return mountpoint + "." + opts["port"]


def _get_freebsd_established_loopback_ports():
    """
    Return the set of local ports (as strings) with an ESTABLISHED tcp4
    loopback (127.0.0.1) connection, per sockstat(1), or None if sockstat
    could not be run. The kernel NFS client's connection to a live efs-proxy
    shows up here; an orphaned efs-proxy (e.g. left over from a failed mount
    attempt) only has its LISTEN socket, which sockstat reports with a
    foreign address of "*:*".
    """
    try:
        process = subprocess.run(
            ["sockstat", "-4"],
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            universal_newlines=True,
            timeout=5,
        )
    except Exception as e:
        logging.warning("Unable to run sockstat: %s", e)
        return None

    established_ports = set()
    for line in process.stdout.splitlines():
        parts = line.split()
        if len(parts) < 3:
            continue
        proto, local, foreign = parts[-3], parts[-2], parts[-1]
        if not proto.startswith("tcp"):
            continue
        if foreign in ("*:*", "*.*"):
            continue
        if not local.startswith("127.0.0.1:"):
            continue
        established_ports.add(local.rsplit(":", 1)[1])
    return established_ports


def _freebsd_proxy_port_established(port):
    """
    Return True if `port` has an ESTABLISHED tcp4 loopback connection (efs-proxy
    alive and serving the kernel NFS client), False if it does not, or None if
    sockstat could not be run. Used by the FreeBSD stunnel health check in place
    of a `df` probe: a live proxy keeps a persistent ESTABLISHED loopback socket
    even when the mount is idle, whereas `df` measures the whole end-to-end path
    (including the EFS backend) and times out on backend slowness alone.
    """
    established_ports = _get_freebsd_established_loopback_ports()
    if established_ports is None:
        return None
    return port in established_ports


def get_current_local_nfs_mounts(mount_file="/proc/mounts"):
    """
    Return a dict of the current NFS mounts for servers running on localhost, keyed by the mountpoint and port as it
    appears in EFS watchdog state files.
    """
    mounts = []

    if sys.platform.startswith("freebsd"):
        # FreeBSD: no /proc/mounts, and neither mount(8) nor nfsstat(8) exposes
        # the NFS client's TCP port. Use the watchdog's own state files as the
        # source of truth: each mount created by mount.efs has a state file
        #   fs-<id>.<mountpoint-with-slashes-as-dots>.<port>
        # in STATE_FILE_DIR. Cross-check with `mount -t nfs` so we skip state
        # files whose mountpoint has already been unmounted. State files (not
        # live proxy sockets) are the source of truth for which mounts exist, so
        # the watchdog still notices a dead efs-proxy and restarts it; sockstat
        # is used only below to pick the live port when a mountpoint has more
        # than one state file (see the dedup note there).
        live_mps = set()
        try:
            process = subprocess.run(
                ["mount", "-t", "nfs"],
                check=True,
                stdout=subprocess.PIPE,
                universal_newlines=True,
            )
            for line in process.stdout.splitlines():
                parts = line.split()
                if len(parts) >= 3 and parts[1] == "on":
                    live_mps.add(parts[2])
        except Exception as e:
            logging.warning("Unable to list NFS mounts: %s", e)

        if live_mps:
            try:
                state_files = os.listdir(STATE_FILE_DIR)
            except OSError:
                state_files = []
            # A mountpoint can end up with more than one state file/port pair,
            # e.g. when mount.efs is retried on cold start after efs-proxy lost
            # the race against mount_nfs: the failed attempt's efs-proxy + state
            # file are never cleaned up, leaving a stale port alongside the one
            # the mount actually uses. The kernel NFS client's loopback
            # connection to the live proxy's port shows up as an ESTABLISHED
            # tcp4 socket on 127.0.0.1:<port> in sockstat(1), whereas an
            # orphaned proxy only has its LISTEN socket. Use that to identify
            # the truly live port per mountpoint; any other duplicate for the
            # same mountpoint is left out of the returned mounts so the existing
            # stale-mount cleanup path in check_efs_mounts
            # (mark_as_unmounted/clean_up_mount_state) can reap its orphaned
            # efs-proxy and state file.
            established_ports = _get_freebsd_established_loopback_ports()

            candidates = {}
            for sf in state_files:
                if not sf.startswith("fs-"):
                    continue
                if sf.endswith("+") or "stunnel-config" in sf:
                    continue
                # fs-<id>.<mountpoint-with-slashes-as-dots>.<port>
                stem_port = sf.rsplit(".", 1)
                if len(stem_port) != 2:
                    continue
                stem, port = stem_port
                try:
                    int(port)
                except ValueError:
                    continue
                inner = stem[len("fs-"):]
                if "." not in inner:
                    continue
                _, _, mp_enc = inner.partition(".")
                mp = "/" + mp_enc.replace(".", "/")
                if mp not in live_mps:
                    continue
                is_established = established_ports is None or port in established_ports
                current = candidates.get(mp)
                # Prefer a port with a confirmed established loopback connection
                # over one without; if sockstat is unavailable (established_ports
                # is None) or ambiguous (e.g. more than one port for the
                # mountpoint looks established, such as during the brief overlap
                # of a watchdog-triggered restart), keep the first one found
                # rather than silently dropping a possibly-live mount.
                if current is None or (is_established and not current[1]):
                    candidates[mp] = (port, is_established)

            for mp, (port, _is_established) in candidates.items():
                mounts.append(
                    Mount._make(
                        ["127.0.0.1:/", mp, "nfs", "port=" + port, 0, 0]
                    )
                )
    elif not check_if_running_on_macos():
        with open(mount_file) as f:
            for mount in f:
                try:
                    mounts.append(Mount._make(mount.strip().split()))
                except Exception as e:
                    # Make sure nfs mounts being skipped are made apparent
                    if " nfs4 " in mount:
                        logging.warning(
                            'Watchdog ignoring malformed nfs4 mount "%s": %s', mount, e
                        )
                    else:
                        logging.debug(
                            'Watchdog ignoring malformed mount "%s": %s', mount, e
                        )
    else:
        # stat command on MacOS does not have '--file-system' option to verify the filesystem type of a mount point,
        # traverse all the mounts, and find if current mount point is already mounted
        process = subprocess.run(
            ["mount", "-t", "nfs"],
            check=True,
            stdout=subprocess.PIPE,
            universal_newlines=True,
        )
        stdout = process.stdout
        if stdout:
            output = stdout.split("\n")
            for mount in output:
                _mount = mount.split()
                if len(_mount) >= 4:
                    mount_ops = get_nfs_mount_options_on_macos(_mount[2], _mount[0])
                    # Sample output: 127.0.0.1:/ on /Users/ec2-user/efs (nfs)
                    mounts.append(
                        Mount._make(
                            [
                                _mount[0],
                                _mount[2],
                                _mount[3],
                                mount_ops if mount_ops else "",
                                0,
                                0,
                            ]
                        )
                    )
        else:
            logging.warning("No nfs mounts found")

    mounts = [m for m in mounts if m.server.startswith("127.0.0.1") and "nfs" in m.type]

    mount_dict = {}
    for m in mounts:
        safe_mnt = get_file_safe_mountpoint(m)
        if safe_mnt:
            mount_dict[safe_mnt] = m

    return mount_dict


def get_nfs_mount_options_on_macos(mount_point, mount_server="127.0.0.1:/"):
    if not mount_point:
        logging.warning("Unable to get local mount options with empty mount point")
        return None

    try:
        process = subprocess.run(
            ["nfsstat", "-f", "JSON", "-m", mount_point],
            check=True,
            stdout=subprocess.PIPE,
            universal_newlines=True,
            timeout=NFSSTAT_TIMEOUT,
        )
        stdout = process.stdout
        if not stdout:
            logging.warning(
                "Unable to get local mount options with mount point: %s", mount_point
            )
            return None
        try:
            state_json = json.loads(stdout)
        except ValueError:
            logging.exception("Unable to parse json of %s", stdout)
            return None
        try:
            return ",".join(
                state_json.get(mount_server)
                .get("Original mount options")
                .get("NFS parameters")
            )
        except AttributeError:
            logging.exception("Unable to get object in %s", state_json)
            return None
    except subprocess.TimeoutExpired:
        logging.warning(
            "Fetching nfs mount parameters timed out for mount point %s. Ignoring port option.",
            mount_point,
        )
        return None


def get_state_files(state_file_dir):
    """
    Return a dict of the absolute path of state files in state_file_dir,
    keyed by the mountpoint and port portion of the filename.
    """
    state_files = {}

    if os.path.isdir(state_file_dir):
        for sf in os.listdir(state_file_dir):
            if not sf.startswith(FS_PREFIX) or os.path.isdir(
                os.path.join(state_file_dir, sf)
            ):
                continue

            # This translates the state file name "fs-deadbeaf.home.user.mnt.12345"
            # into file-safe mountpoint "home.user.mnt.12345"
            first_period = sf.find(".")
            mount_point_and_port = sf[first_period + 1 :]
            logging.debug(
                'Translating "%s" into mount point and port "%s"',
                sf,
                mount_point_and_port,
            )
            state_files[mount_point_and_port] = sf

    return state_files


def get_orphaned_temp_state_files(state_file_dir):
    """Return "~fs-" temp state files, which get_state_files does not see."""
    temp_prefix = "~" + FS_PREFIX
    orphans = []

    if os.path.isdir(state_file_dir):
        for sf in os.listdir(state_file_dir):
            path = os.path.join(state_file_dir, sf)
            if sf.startswith(temp_prefix) and not os.path.isdir(path):
                orphans.append(path)

    return orphans


# Fallback for temp state files that do not record their writer (written by an
# older mount helper): one past this age is assumed abandoned.
ORPHANED_TEMP_STATE_FILE_GRACE_SEC = 300


def _remove_orphaned_path(path):
    try:
        os.remove(path)
    except OSError as e:
        if e.errno != errno.ENOENT:
            logging.debug("Failed to remove orphaned path %s: %s", path, e)


def remove_stale_scratch_files(state_file_dir, grace_period_sec, now):
    """Remove "~*.tmp" scratch files left by a mount helper killed mid-write.

    A scratch file is live for one json.dump, so one past the grace period
    is garbage. No scan matches the name, so nothing else would remove it.
    """
    if not os.path.isdir(state_file_dir):
        return
    for sf in os.listdir(state_file_dir):
        path = os.path.join(state_file_dir, sf)
        if not (sf.startswith("~") and sf.endswith(".tmp")) or os.path.isdir(path):
            continue
        try:
            if now - os.path.getmtime(path) < grace_period_sec:
                continue
        except OSError:
            continue
        logging.info("Removing stale scratch file %s", path)
        _remove_orphaned_path(path)


def get_process_start_time(pid):
    """Return the start time of pid, or None if it is not running.

    Linux: field 22 of /proc/<pid>/stat, clock ticks since boot. macOS: the
    fixed-format `ps -o lstart` string. Only compared for equality.
    """
    if check_if_running_on_macos():
        return _get_process_start_time_macos(pid)
    try:
        with open(PROC_STAT_PATH_FORMAT % pid, "rb") as f:
            stat_line = f.read()
    except OSError:
        return None
    # The name in field 2 may contain spaces or parentheses; it ends at the last ")".
    fields_after_name = stat_line[stat_line.rfind(b")") + 1 :].split()
    try:
        return int(fields_after_name[19])
    except (IndexError, ValueError):
        return None


# Local copy of efs_utils_common.proxy.PS_LSTART_ENV: `ps -o lstart` is formatted
# with the caller's locale and time zone, so both sides pin them.
PS_LSTART_ENV = {"LC_ALL": "C", "TZ": "UTC", "PATH": "/bin:/usr/bin"}


def _get_process_start_time_macos(pid):
    p = subprocess.Popen(
        ["ps", "-p", str(pid), "-o", "lstart="],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        close_fds=True,
        env=PS_LSTART_ENV,
    )
    try:
        out = p.communicate(timeout=PROCESS_NAME_TIMEOUT_SEC)[0]
    except subprocess.TimeoutExpired:
        p.kill()
        p.communicate()
        return None
    return out.decode().strip() or None


def is_recorded_proxy_pid_stale(state):
    """True if the state's pid now belongs to another process (or none)."""
    start_time = state.get("pid_start_time")
    if not state.get("pid") or start_time is None:
        return False
    return get_process_start_time(state["pid"]) != start_time


def is_state_file_writer_alive(state):
    """True/False if the mount helper that wrote this state is alive; None if unknown."""
    pid = state.get("writer_pid")
    start_time = state.get("writer_start_time")
    if not pid or start_time is None:
        return None
    # pid and start time together identify the process; a reused pid has a new start time.
    return get_process_start_time(pid) == start_time


def reconcile_orphaned_temp_state_files(
    state_file_dir=STATE_FILE_DIR,
    grace_period_sec=ORPHANED_TEMP_STATE_FILE_GRACE_SEC,
):
    """Finalize temp state files whose mount helper died before renaming them.

    Once finalized, check_efs_mounts restarts efs-proxy if the mount is live or
    cleans up if it is not. Temps that cannot be finalized are removed, as are
    stale "~*.tmp" scratch files.
    """
    now = time.time()
    remove_stale_scratch_files(state_file_dir, grace_period_sec, now)
    for temp_path in get_orphaned_temp_state_files(state_file_dir):
        try:
            past_grace = now - os.path.getmtime(temp_path) >= grace_period_sec
        except OSError as e:
            logging.debug(
                "Could not stat orphaned temp state file %s: %s", temp_path, e
            )
            continue

        final_name = os.path.basename(temp_path)[1:]
        final_path = os.path.join(state_file_dir, final_name)
        if os.path.exists(final_path):
            if past_grace:
                logging.info(
                    "Removing stale temp state file %s; finalized state file %s exists",
                    temp_path,
                    final_name,
                )
                _remove_orphaned_path(temp_path)
            continue

        state = {}
        try:
            with open(temp_path) as f:
                state = json.load(f)
        except (ValueError, OSError) as e:
            logging.debug(
                "Could not parse orphaned temp state file %s: %s", temp_path, e
            )
        # start_tls_tunnel needs "cmd"; a temp without it is a torn write.
        if not state.get("cmd"):
            if past_grace:
                logging.warning(
                    "Removing unreadable orphaned temp state file %s for mountpoint %s",
                    temp_path,
                    state.get("mountpoint"),
                )
                _remove_orphaned_path(temp_path)
            continue

        writer_alive = is_state_file_writer_alive(state)
        if writer_alive or (writer_alive is None and not past_grace):
            logging.debug(
                "Temp state file %s may be a mount in progress, skipping", temp_path
            )
            continue

        logging.warning(
            "Finalizing orphaned temp state file %s for mountpoint %s",
            temp_path,
            state.get("mountpoint"),
        )
        try:
            os.rename(temp_path, final_path)
        except OSError as e:
            # The writer may have renamed it first.
            if e.errno != errno.ENOENT:
                logging.debug(
                    "Failed to finalize orphaned temp state file %s: %s", temp_path, e
                )
            continue
        # clean_up_previous_tunnel_pids only runs at startup, so a pid that has
        # since been reused would otherwise pass as this mount's proxy.
        if is_recorded_proxy_pid_stale(state):
            logging.info(
                "Dropping stale proxy pid %s from %s", state.pop("pid"), final_name
            )
            state.pop("pid_start_time", None)
            rewrite_state_file(state, state_file_dir, final_name)


def get_pid_in_state_dir(state_file, state_file_dir):
    """
    :param state_file: The state file path, e.g. fs-deadbeef.mnt.20560.
    :param state_file_dir: The state file dir path, e.g. /var/run/efs.
    """
    state_dir_pid_path = os.path.join(
        state_file_dir, state_file + "+", STUNNEL_PID_FILE
    )
    # Open directly rather than checking os.path.exists() first: under high mount
    # churn the mount's own unmount teardown can delete this pid file between the
    # existence check and the open, and the resulting FileNotFoundError would crash
    # the watchdog. Letting open() answer "does it exist" atomically avoids that race.
    try:
        with open(state_dir_pid_path) as f:
            return f.read()
    except FileNotFoundError:
        return None


def is_mount_stunnel_proc_running(state_pid, state_file, state_file_dir):
    """
    Check whether the PID in the state file corresponds to a running efs-proxy/stunnel process.
    Although this code was originally written to check if stunnel is running, we've modified
    it to support the efs-proxy process as well.
    The proxy or stunnel process is counted as running iff:
    1. The pid in state file is not None.
    2. The process running with the pid is a stunnel process. This is validated through process command name.
    3. The process can be reached via os.kill(pid, 0).
    4. Every launched stunnel process will write its process id to the pid file in the mount state_file_dir, and only
       when the stunnel is terminated this pid file can be removed. Check whether the stunnel pid file exists and its
       value is equal to the pid documented in state file. This step is to make sure we don't send signal later to any
       stunnel process that is not owned by the mount.

    :param state_pid: The pid in state file.
    :param state_file: The state file path, e.g. fs-deadbeef.mnt.20560.
    :param state_file_dir: The state file dir path, e.g. /var/run/efs.
    """
    if not state_pid:
        logging.debug("State pid is None for %s", state_file)
        return False

    process_name, process_state = check_process_name_and_state(state_pid)
    if not process_name or (
        "efs-proxy" not in str(process_name) and "stunnel" not in str(process_name)
    ):
        logging.debug(
            "Process running on %s is not an efs-proxy or stunnel process, process name: %s.",
            state_pid,
            str(process_name) if process_name else "",
        )
        return False

    # A zombie keeps its name until reaped, so the name alone is not enough.
    if process_state in DEAD_RUN_STATES:
        logging.debug(
            "Process running on %s has exited, run state %s, for %s.",
            state_pid,
            str(process_state),
            state_file,
        )
        return False

    if not is_pid_running(state_pid):
        logging.debug(
            "Stunnel or efs-proxy process with pid %s is not running anymore for %s.",
            state_pid,
            state_file,
        )
        return False

    pid_in_stunnel_pid_file = get_pid_in_state_dir(state_file, state_file_dir)
    # efs-utils versions older than 1.32.2 does not create a pid file in state dir
    # To avoid the healthy stunnel established by those version to be treated as not running due to the missing pid file, which can result in stunnel being constantly restarted,
    # assuming the stunnel is still running even if the stunnel pid file does not exist.
    if not pid_in_stunnel_pid_file:
        logging.debug(
            "Pid file of stunnel does not exist for %s. It is possible that the stunnel is no longer running or the mount was mounted using an older version efs-utils (<1.32.2). Assuming the stunnel with pid %s is still running.",
            state_file,
            state_pid,
        )

    elif int(state_pid) != int(pid_in_stunnel_pid_file):
        logging.warning(
            "Stunnel pid mismatch in state file (pid = %s) and stunnel pid file (pid = %s). Assuming the "
            "stunnel is not running.",
            int(state_pid),
            int(pid_in_stunnel_pid_file),
        )
        return False

    logging.debug("TLS tunnel for %s is running with pid %s", state_file, state_pid)
    return True


def is_pid_running(pid):
    if not pid:
        return False
    try:
        os.kill(pid, 0)
        return True
    except OSError:
        return False


def check_if_platform_is_mac():
    return sys.platform in MAC_OS_PLATFORM_LIST


def get_system_release_version():
    # MacOS does not maintain paths /etc/os-release and /etc/sys-release
    if check_if_platform_is_mac():
        return platform.platform()

    try:
        with open(SYSTEM_RELEASE_PATH) as f:
            return f.read().strip()
    except IOError:
        logging.debug("Unable to read %s", SYSTEM_RELEASE_PATH)

    try:
        with open(OS_RELEASE_PATH) as f:
            for line in f:
                line = line.strip()
                if line.startswith("PRETTY_NAME="):
                    value = line.split("=", 1)[1].strip()
                    return value.strip('"').strip("'")
    except IOError:
        logging.debug("Unable to read %s", OS_RELEASE_PATH)

    return DEFAULT_UNKNOWN_VALUE


# The installed watchdog is standalone and cannot import efs_utils_common.
# Keep this parser aligned with platform_utils.get_linux_kernel_version.
# Parse Linux kernel version from platform.release(), padding invalid or short
# versions with zeroes so comparisons remain deterministic.
def get_linux_kernel_version(desired_length):
    release = platform.release()
    version = []
    try:
        version = [int(v) for v in release.split("-", 1)[0].split(".")[:desired_length]]
    except ValueError:
        logging.warning("Failed to parse linux kernel version from %s", release)
    for _ in range(len(version), desired_length):
        version.append(0)
    return version


def find_command_path(command, install_method):
    # If not running on macOS, use linux paths
    if not check_if_platform_is_mac():
        env_path = (
            "/sbin:/usr/sbin:/usr/local/sbin:/root/bin:/usr/local/bin:/usr/bin:/bin"
        )
    # Homebrew on x86 macOS uses /usr/local/bin; Homebrew on Apple Silicon macOS uses /opt/homebrew/bin since v3.0.0
    # For more information, see https://brew.sh/2021/02/05/homebrew-3.0.0/
    else:
        env_path = "/opt/homebrew/bin:/usr/local/bin"

    existing_path = os.environ.get("PATH", "")
    search_path = env_path + ":" + existing_path if existing_path else env_path

    env = os.environ.copy()
    env["PATH"] = search_path

    try:
        path = subprocess.check_output(["which", command], env=env)
        return path.strip().decode()
    except subprocess.CalledProcessError as e:
        fatal_error(
            "Failed to locate %s in %s - %s" % (command, env_path, install_method), e
        )


# In ECS amazon linux 2, we start stunnel using `nsenter` which will run as a subprocess of bash, utilizes the `setns`
# system call to join an existing namespace and then executes the specified program using `exec`. Any exception won't
# be caught properly by subprocess.
# As a precaution on ECS AL2 that stunnel bin is removed after installing new efs-utils, and watchdog cannot launch
# stunnel for previous old mount, we do a replacement of stunnel path in the command to the stunnel5 path.
#
def update_stunnel_command_for_ecs_amazon_linux_2(
    command, state, state_file_dir, state_file
):
    if (
        "nsenter" in command
        and "stunnel5" not in " ".join(command)
        and get_system_release_version() in AMAZON_LINUX_2_RELEASE_VERSIONS
    ):
        for i in range(len(command)):
            if "stunnel" in command[i] and "stunnel-config" not in command[i]:
                command[i] = find_command_path("stunnel5", STUNNEL_INSTALLATION_MESSAGE)
                break
        logging.info(
            "Rewriting %s with new stunnel cmd: %s for ECS Amazon Linux 2 platform.",
            state_file,
            " ".join(state["cmd"]),
        )
        rewrite_state_file(state, state_file_dir, state_file)
    return command


def command_uses_efs_proxy(command):
    """
    Accepts a list of strings which represents the command that was used
    to start or efs-proxy. If the command contains efs-proxy, return True.

    Since we control the filepath in which the efs-proxy executable is stored, we
    know that we will not run into situations where a directory on the filepath is named
    efs-proxy but the executable command is something else, like stunnel.
    """
    for i in range(len(command)):
        if EFS_PROXY_BIN in command[i]:
            return True

    return False


# The watchdog keeps its own reference to the listening socket of each efs-proxy mount, so the
# socket, and with it the mount's loopback port, outlives the proxy. While the watchdog holds
# it, the port stays bound and no other process, of any user, can bind it, so the kernel NFS
# client cannot be reconnected to anyone else. A restarted proxy is handed the same socket with
# --listen-fd. No socket option that lets another socket share the port is used.
#
# The watchdog gets the socket in one of these ways:
# - The mount helper hands its bound socket over a Unix socket in the state file directory
#   when it starts efs-proxy.
# - For a running efs-proxy whose socket it does not hold (the watchdog was restarted, or the
#   mount was made by an older helper or while the watchdog was not running), the watchdog
#   copies the socket from the proxy with pidfd_getfd, on Linux 5.6 and later.
# - efs-proxy hands its own socket over the same Unix socket, again whenever the watchdog
#   opens that socket anew, so a restarted watchdog gets it back on any kernel.
# - Otherwise, the watchdog binds the port the first time the proxy is restarted, and keeps
#   that socket from then on.
LISTEN_SOCKET_HANDOFF_NAME = "watchdog-listen-sockets.sock"
LISTEN_SOCKET_HANDOFF_BACKLOG = 128
# The backlog efs-proxy listens with, for a socket the watchdog binds for a restart.
LISTEN_BACKLOG = 1024
# State file names are bounded by the file system's NAME_MAX.
LISTEN_SOCKET_HANDOFF_MAX_NAME_BYTES = 255

HeldListenSocket = namedtuple("HeldListenSocket", ["sock", "port"])

# A running efs-proxy whose socket the watchdog does not hold (the watchdog was restarted, or
# the mount was made by an older mount helper) has its listening socket copied from it with
# pidfd_getfd, on Linux 5.6 and later. Elsewhere, efs-proxy hands its socket over itself.
# Same numbers on every architecture: both syscalls are in the table shared by all of them.
PIDFD_OPEN_SYSCALL = 434
PIDFD_GETFD_SYSCALL = 438
PROC_NET_TCP_FILE = "/proc/net/tcp"
# TCP_LISTEN in /proc/net/tcp.
PROC_NET_TCP_LISTEN_STATE = "0A"
# Why sockets cannot be copied from efs-proxy on this host, once that is known; None if they
# can, or it is not known yet. Set once, so the reason is logged once.
pidfd_getfd_unavailable_reason = None

# Held listening sockets, keyed by the final name of the mount's state file.
held_listen_sockets = {}
# Inode of the socket file each open handoff socket was bound to, keyed by file descriptor.
listen_socket_handoff_inodes = {}
# State files whose socket has been matched to their state at least once.
claimed_listen_sockets = set()


class TlsPortUnavailableError(Exception):
    pass


def get_tunnel_listen_port(state_file, state):
    """Return the loopback port of the efs-proxy the state describes, or None.

    None for stunnel, which cannot take over a socket, for a proxy started in another network
    namespace, and on platforms other than Linux.
    """
    command = state.get("cmd") or []
    if sys.platform != "linux" or not command_uses_efs_proxy(command):
        return None
    if os.path.basename(command[0]) == "nsenter":
        return None
    port = state.get("tls_port")
    if isinstance(port, int) and not isinstance(port, bool):
        return port
    # State files written by older mount helpers have no "tls_port".
    return get_port_from_state_file_name(state_file)


def get_loopback_port(sock):
    """Return the port of a TCP socket bound to the tunnel's loopback address, or None."""
    try:
        if sock.family != socket.AF_INET or sock.type != socket.SOCK_STREAM:
            return None
        address, port = sock.getsockname()
    except OSError:
        return None
    if address != TUNNEL_LISTEN_ADDRESS or port == 0:
        return None
    return port


# The ioctl that returns a file descriptor of a socket's network namespace, on Linux 4.9 and
# later (SIOCGSKNS in linux/sockios.h).
SIOCGSKNS = 0x894C
WATCHDOG_NETWORK_NAMESPACE_PATH = "/proc/self/ns/net"


def is_in_watchdog_network_namespace(sock: socket.socket) -> bool:
    """Whether `sock` belongs to the watchdog's network namespace.

    True when the namespaces cannot be read, as before Linux 4.9, where the kernel cannot report
    a socket's namespace. A socket handed over then for a proxy started with nsenter is released
    by claim_listen_socket instead.
    """
    try:
        namespace_fd: int = fcntl.ioctl(sock.fileno(), SIOCGSKNS)
    except OSError as e:
        logging.debug("Cannot read the network namespace of a socket: %s", e)
        return True
    try:
        socket_namespace: os.stat_result = os.fstat(namespace_fd)
        watchdog_namespace: os.stat_result = os.stat(WATCHDOG_NETWORK_NAMESPACE_PATH)
    except OSError as e:
        logging.debug("Cannot compare the network namespaces of a socket: %s", e)
        return True
    finally:
        os.close(namespace_fd)
    return (socket_namespace.st_dev, socket_namespace.st_ino) == (
        watchdog_namespace.st_dev,
        watchdog_namespace.st_ino,
    )


def hold_listen_socket(state_file, sock, port):
    previous = held_listen_sockets.pop(state_file, None)
    if previous is not None and previous.sock is not sock:
        previous.sock.close()
    held_listen_sockets[state_file] = HeldListenSocket(sock, port)


def release_listen_socket(state_file):
    claimed_listen_sockets.discard(state_file)
    held = held_listen_sockets.pop(state_file, None)
    if held is not None:
        held.sock.close()
        logging.debug("Released the listening socket of %s", state_file)


def open_listen_socket_handoff(state_file_dir=STATE_FILE_DIR, log_failure=True):
    """Return a non-blocking Unix socket on which listening sockets are handed over.

    The socket file is created only accessible to root, and every connection is checked to
    come from root, so a socket is only accepted from a mount helper or efs-proxy. With `log_failure`
    False, a failure is only logged at debug level, so that a retry on every poll does not
    repeat the warning.
    """
    if sys.platform != "linux":
        return None
    # The first mount creates the directory, often after the watchdog has started at boot.
    # The caller tries again on every poll until it exists.
    if not os.path.isdir(state_file_dir):
        return None
    path = os.path.join(state_file_dir, LISTEN_SOCKET_HANDOFF_NAME)
    server = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    try:
        try:
            os.unlink(path)
        except FileNotFoundError:
            pass
        old_umask = os.umask(0o177)
        try:
            server.bind(path)
        finally:
            os.umask(old_umask)
        os.chmod(path, 0o600)
        server.listen(LISTEN_SOCKET_HANDOFF_BACKLOG)
        server.setblocking(False)
        listen_socket_handoff_inodes[server.fileno()] = os.stat(path).st_ino
    except OSError as e:
        server.close()
        logging.log(
            logging.WARNING if log_failure else logging.DEBUG,
            "Cannot receive listening sockets from the mount helper at %s: %s. The loopback "
            "port of a new mount is free between its proxy exiting and its first restart. "
            "Trying again on every poll.",
            path,
            e,
        )
        return None
    logging.info("Receiving listening sockets from the mount helper at %s", path)
    return server


def is_listen_socket_handoff_current(server):
    """Whether mount helpers can still reach `server`: its socket file is the one it bound.

    Removing the files in the state file directory removes the socket file too, and a mount
    helper then cannot connect, although the watchdog's socket is still open.
    """
    try:
        path = server.getsockname()
        st = os.stat(path)
    except (OSError, TypeError):
        return False
    return stat.S_ISSOCK(st.st_mode) and st.st_ino == listen_socket_handoff_inodes.get(
        server.fileno()
    )


def close_listen_socket_handoff(server):
    listen_socket_handoff_inodes.pop(server.fileno(), None)
    server.close()


def reopen_listen_socket_handoff_if_needed(server, state_file_dir=STATE_FILE_DIR):
    """Return the handoff socket to use for this poll, opening it again if it is gone."""
    if server is not None and not is_listen_socket_handoff_current(server):
        logging.info(
            "The socket file listening sockets are handed over on was removed, "
            "opening it again"
        )
        close_listen_socket_handoff(server)
        server = None
    if server is None:
        server = open_listen_socket_handoff(state_file_dir, log_failure=False)
    return server


def get_peer_uid(conn):
    creds = conn.getsockopt(
        socket.SOL_SOCKET, socket.SO_PEERCRED, struct.calcsize("3i")
    )
    return struct.unpack("3i", creds)[1]


def receive_handed_off_socket(conn):
    """Read one state file name and listening socket from a mount helper or efs-proxy."""
    if get_peer_uid(conn) != 0:
        logging.warning("Ignoring a listening socket handed over by a non-root process")
        return
    conn.settimeout(1)
    # Close-on-exec, so that no process the watchdog starts keeps the port bound, unless the
    # socket is passed to it on purpose.
    message, ancdata, flags, _ = conn.recvmsg(
        LISTEN_SOCKET_HANDOFF_MAX_NAME_BYTES,
        socket.CMSG_SPACE(struct.calcsize("i")),
        socket.MSG_CMSG_CLOEXEC,
    )
    fds = []
    for level, kind, data in ancdata:
        if level == socket.SOL_SOCKET and kind == socket.SCM_RIGHTS:
            usable = len(data) - len(data) % struct.calcsize("i")
            fds.extend(
                struct.unpack("%di" % (usable // struct.calcsize("i")), data[:usable])
            )
    socks = []
    try:
        # A peer can pass any kind of fd; wrapping one that is not a socket raises OSError.
        # Close that fd and the ones after it, so none leaks; the finally closes the rest.
        for i, fd in enumerate(fds):
            try:
                socks.append(socket.socket(fileno=fd))
            except OSError:
                for unwrapped in fds[i:]:
                    try:
                        os.close(unwrapped)
                    except OSError:
                        pass
                raise
        state_file = message.decode("utf-8", "replace")
        if (
            len(socks) != 1
            or flags & (socket.MSG_TRUNC | socket.MSG_CTRUNC)
            or not state_file.startswith(FS_PREFIX)
            or os.path.basename(state_file) != state_file
        ):
            logging.warning("Ignoring a malformed listening socket handoff")
            return
        # Matched against the mount's port once its state file is read; see
        # claim_listen_socket.
        port = get_loopback_port(socks[0])
        if port is None:
            logging.warning(
                "Ignoring the listening socket handed over for %s", state_file
            )
            return
        # Held, a socket from the mount's network namespace keeps the port bound there, so a
        # proxy the watchdog restarts in that namespace could not bind it.
        if not is_in_watchdog_network_namespace(socks[0]):
            logging.debug(
                "Ignoring the listening socket handed over for %s from another network "
                "namespace",
                state_file,
            )
            return
        hold_listen_socket(state_file, socks.pop(), port)
        logging.debug("Holding the listening socket of %s on port %d", state_file, port)
    finally:
        for sock in socks:
            sock.close()


def receive_handed_off_listen_sockets(server):
    """Accept every listening socket handed over since the last poll."""
    if server is None:
        return
    while True:
        try:
            conn, _ = server.accept()
        except (BlockingIOError, InterruptedError):
            return
        except OSError as e:
            logging.warning("Cannot accept a listening socket handoff: %s", e)
            return
        try:
            receive_handed_off_socket(conn)
        except (OSError, ValueError) as e:
            logging.warning("Cannot receive a listening socket handoff: %s", e)
        finally:
            conn.close()


def claim_listen_socket(state_file, state):
    """Keep the held socket of a mount only if it matches the mount's state.

    A socket handed over for a tunnel that cannot take one over is released too. efs-proxy
    started with nsenter hands over its socket from the mount's network namespace. Held, that
    socket keeps the port bound there, so a proxy the watchdog restarts in that namespace
    cannot bind it.
    """
    held = held_listen_sockets.get(state_file)
    if held is None:
        return
    port = get_tunnel_listen_port(state_file, state)
    if port is None:
        logging.debug(
            "The tunnel of %s cannot take over a listening socket, releasing the one handed over",
            state_file,
        )
        release_listen_socket(state_file)
        return
    if held.port != port:
        logging.warning(
            "The listening socket held for %s is not on its port, releasing it",
            state_file,
        )
        release_listen_socket(state_file)
        return
    claimed_listen_sockets.add(state_file)


def find_listening_socket_inode(port, proc_file=PROC_NET_TCP_FILE):
    """Return the inode of the socket listening on 127.0.0.1:`port`, or None."""
    local_address = "0100007F:%04X" % port
    try:
        with open(proc_file) as f:
            next(f, None)
            for line in f:
                fields = line.split()
                if (
                    len(fields) > 9
                    and fields[1] == local_address
                    and fields[3] == PROC_NET_TCP_LISTEN_STATE
                ):
                    return int(fields[9])
    except (IOError, OSError, ValueError) as e:
        logging.debug("Unable to read %s: %s", proc_file, e)
    return None


def find_fd_of_socket(pid, inode):
    """Return the number of process `pid`'s file descriptor for socket `inode`, or None."""
    fd_dir = "/proc/%d/fd" % pid
    target = "socket:[%d]" % inode
    try:
        names = os.listdir(fd_dir)
    except OSError as e:
        logging.debug("Unable to list %s: %s", fd_dir, e)
        return None
    for name in names:
        try:
            if os.readlink(os.path.join(fd_dir, name)) == target:
                return int(name)
        except (OSError, ValueError):
            continue
    return None


def _syscall(number, *args):
    libc = ctypes.CDLL(None, use_errno=True)
    libc.syscall.restype = ctypes.c_long
    result = libc.syscall(ctypes.c_long(number), *[ctypes.c_long(a) for a in args])
    if result == -1:
        err = ctypes.get_errno()
        raise OSError(err, os.strerror(err))
    return result


def pidfd_open(pid):
    return _syscall(PIDFD_OPEN_SYSCALL, pid, 0)


def pidfd_getfd(pidfd, target_fd):
    """Return a copy, close-on-exec, of file descriptor `target_fd` of the pidfd's process."""
    return _syscall(PIDFD_GETFD_SYSCALL, pidfd, target_fd, 0)


def disable_pidfd_getfd(reason):
    global pidfd_getfd_unavailable_reason
    pidfd_getfd_unavailable_reason = reason
    logging.info(
        "Cannot copy listening sockets from running efs-proxy processes (%s). Each mount's "
        "port is held once its efs-proxy hands its socket over, or from the proxy's first "
        "restart",
        reason,
    )


def copy_listen_socket_from_proxy(state_file, state, state_file_dir=STATE_FILE_DIR):
    """Hold a copy of the listening socket of the mount's running efs-proxy.

    For a mount whose socket the watchdog does not hold. Best effort: on failure the mount
    is protected once its efs-proxy hands the socket over, or from the proxy's first restart.
    """
    if pidfd_getfd_unavailable_reason is not None or state_file in held_listen_sockets:
        return
    port = get_tunnel_listen_port(state_file, state)
    pid = state.get("pid")
    if port is None or not pid:
        return
    try:
        pidfd = pidfd_open(pid)
    except OSError as e:
        if e.errno in (errno.ENOSYS, errno.EPERM, errno.EACCES):
            disable_pidfd_getfd("pidfd_open: %s" % e)
        else:
            logging.debug(
                "pidfd_open of efs-proxy %d for %s failed: %s", pid, state_file, e
            )
        return
    try:
        # The pidfd refers to this exact process, so checking it now rules out a pid that
        # was reused after the state file was written.
        if is_recorded_proxy_pid_stale(state) or not is_mount_stunnel_proc_running(
            pid, state_file, state_file_dir
        ):
            return
        inode = find_listening_socket_inode(port)
        target_fd = None if inode is None else find_fd_of_socket(pid, inode)
        if target_fd is None:
            logging.debug(
                "efs-proxy %d of %s has no socket listening on port %d",
                pid,
                state_file,
                port,
            )
            return
        try:
            fd = pidfd_getfd(pidfd, target_fd)
        except OSError as e:
            if e.errno in (errno.ENOSYS, errno.EPERM, errno.EACCES):
                disable_pidfd_getfd("pidfd_getfd: %s" % e)
            else:
                logging.debug(
                    "pidfd_getfd of efs-proxy %d for %s failed: %s", pid, state_file, e
                )
            return
    finally:
        os.close(pidfd)
    try:
        sock = socket.socket(fileno=fd)
    except OSError:
        os.close(fd)
        return
    if get_loopback_port(sock) != port:
        sock.close()
        return
    hold_listen_socket(state_file, sock, port)
    claimed_listen_sockets.add(state_file)
    logging.info(
        "Holding the listening socket of %s on port %d, copied from efs-proxy %d",
        state_file,
        port,
        pid,
    )


def release_listen_sockets_of_removed_mounts(
    state_files, state_file_dir=STATE_FILE_DIR
):
    """Close the sockets of mounts whose state file is gone.

    The mount helper hands a socket over after it writes the mount's temporary "~" state
    file, and renames that file to its final name when the mount is done, however long the
    mount takes. So a socket is kept while either file exists. Both are checked on disk,
    because the rename can happen after `state_files` was listed. A temporary file left by a
    mount helper that died is finalized or removed by reconcile_orphaned_temp_state_files.
    """
    for state_file in list(held_listen_sockets):
        if state_file in state_files:
            continue
        if os.path.exists(os.path.join(state_file_dir, state_file)) or os.path.exists(
            os.path.join(state_file_dir, "~" + state_file)
        ):
            continue
        if state_file not in claimed_listen_sockets:
            logging.info(
                "Releasing the listening socket handed over for %s, which has no state file",
                state_file,
            )
        release_listen_socket(state_file)
    claimed_listen_sockets.intersection_update(held_listen_sockets)


def get_listen_socket_for_restart(state_file, state):
    """Return the listening socket a restarted efs-proxy inherits, or None for other tunnels.

    That is the held socket of the mount. Without one, a socket is bound now and held from then
    on. If the port cannot be bound, another process has it: one that took it while the proxy
    was down, another program using a port in the TLS port range, or the old proxy that has
    not fully exited. They cannot be told apart, and a proxy started now could not serve the
    mount, so the restart is refused.

    A tunnel that cannot inherit a socket gets None, and any socket handed over for it is
    released first, so that the tunnel can bind the port itself.
    """
    claim_listen_socket(state_file, state)
    port = get_tunnel_listen_port(state_file, state)
    if port is None:
        return None
    held = held_listen_sockets.get(state_file)
    if held is not None and held.port == port:
        return held.sock
    sock = socket.socket()
    try:
        # SO_REUSEADDR, so that connections of the proxy that just exited, left in TIME_WAIT
        # on the port, do not block the bind. It would also let another SO_REUSEADDR socket
        # bind the port while neither listens, so listen at once: from then on no other
        # socket can bind the port, and if one did in between, listen fails here.
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        sock.bind((TUNNEL_LISTEN_ADDRESS, port))
        sock.listen(LISTEN_BACKLOG)
    except OSError as e:
        sock.close()
        raise TlsPortUnavailableError(
            "port %d is in use by another process (%s). The mount's NFS traffic may be going "
            "to that process. Unmount and mount the file system again." % (port, e)
        )
    hold_listen_socket(state_file, sock, port)
    claimed_listen_sockets.add(state_file)
    return sock


def popen_tunnel(command, listen_sock):
    """Start the tunnel; efs-proxy inherits `listen_sock`, which the watchdog keeps holding."""
    extra_args = []
    pass_fds = ()
    if listen_sock is not None:
        extra_args = [EFS_PROXY_LISTEN_FD_OPTION, str(listen_sock.fileno())]
        pass_fds = (listen_sock.fileno(),)
    return popen_with_spawn_deadline(
        command + extra_args,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
        start_new_session=True,
        close_fds=True,
        pass_fds=pass_fds,
    )


def start_tls_tunnel(child_procs, state, state_file_dir, state_file):
    """
    Reads the command from the state file, and uses it to start a subprocess.
    This is the command that efs-utils used to spin up the efs-proxy or stunnel process.

    We launch the stunnel and efs-proxy process in a process group so that child processes can be easily killed.
    :param child_procs: list that contains efs-proxy / stunnel processes that the Watchdog instance has spawned
    :param state: the state corresponding to a given mount - the proxy process associated with this mount will be started
    :param state_file_dir: the directory where mount state files are stored
    :param state_file: this function may rewrite the command used to start up the proxy or stunnel process, and thus needs a handle on the state file to update it.
    :return: the pid of the proxy or stunnel process that was spawned
    """
    command = state["cmd"]
    logging.info('Starting TLS tunnel: "%s"', " ".join(command))

    efs_proxy_enabled = command_uses_efs_proxy(command)

    command = update_stunnel_command_for_ecs_amazon_linux_2(
        command, state, state_file_dir, state_file
    )
    listen_sock = get_listen_socket_for_restart(state_file, state)
    tunnel = None
    try:
        tunnel = popen_tunnel(command, listen_sock)
    except FileNotFoundError as e:
        if efs_proxy_enabled:
            logging.warning("Watchdog failed to start efs-proxy due to %s", e)
        else:
            logging.warning("Watchdog failed to start stunnel due to %s", e)

            # https://github.com/kubernetes-sigs/aws-efs-csi-driver/issues/812 It is possible that the stunnel is not
            # present anymore and replaced by stunnel5 on AL2, meanwhile watchdog is attempting to restart stunnel for
            # mount using old efs-utils based on old state file generated during previous mount, which has stale command
            # using stunnel bin. Update the state file if the stunnel does not exist anymore, and use stunnel5 on Al2.
            #
            if get_system_release_version() in AMAZON_LINUX_2_RELEASE_VERSIONS:
                for i in range(len(command)):
                    if "stunnel" in command[i] and "stunnel-config" not in command[i]:
                        command[i] = find_command_path(
                            "stunnel5", STUNNEL_INSTALLATION_MESSAGE
                        )
                        break

                tunnel = popen_with_spawn_deadline(
                    command,
                    stdout=subprocess.DEVNULL,
                    stderr=subprocess.DEVNULL,
                    start_new_session=True,
                    close_fds=True,
                )

                state["cmd"] = command
                logging.info(
                    "Rewriting %s with new stunnel cmd: %s for Amazon Linux 2 platform.",
                    state_file,
                    " ".join(state["cmd"]),
                )
                rewrite_state_file(state, state_file_dir, state_file)

    # We may have used either stunnel or efs-proxy as the TLS tunnel.
    # We want to make it clear in the logs which was used.
    tunnel_process_name = "stunnel"
    if efs_proxy_enabled:
        tunnel_process_name = "efs-proxy"

    if tunnel is None or not is_pid_running(tunnel.pid):
        log_worker_threads_restart_hint(command)
        fatal_error(
            "Failed to initialize %s for %s" % (tunnel_process_name, state_file),
            "Failed to start %s." % tunnel_process_name,
        )

    logging.info("Started %s, pid: %d", tunnel_process_name, tunnel.pid)

    child_procs.append(tunnel)
    return tunnel.pid


def clean_up_mount_state(state_file_dir, state_file, pid, mount_state_dir=None):
    send_signal_to_running_stunnel_process_group(
        pid, state_file, state_file_dir, SIGTERM
    )
    cleanup_mount_state_if_stunnel_not_running(
        pid, state_file, state_file_dir, mount_state_dir
    )


def cleanup_mount_state_if_stunnel_not_running(
    pid, state_file, state_file_dir, mount_state_dir
):
    if is_mount_stunnel_proc_running(pid, state_file, state_file_dir):
        logging.info("TLS tunnel: %d is still running, will retry termination", pid)
    else:
        if not pid:
            logging.info("TLS tunnel has been killed, cleaning up state")
        else:
            logging.info("TLS tunnel: %d is no longer running, cleaning up state", pid)
        state_file_path = os.path.join(state_file_dir, state_file)
        with open(state_file_path) as f:
            state = json.load(f)

        for f in state.get("files", list()):
            logging.debug("Deleting %s", f)
            try:
                os.remove(f)
                logging.debug("Deleted %s", f)
            except OSError as e:
                if e.errno != errno.ENOENT:
                    raise

        os.remove(state_file_path)
        # The proxy has exited and the mount is gone, so free the port: a connection the
        # kernel's NFS client makes during its teardown is refused, not left unanswered.
        release_listen_socket(state_file)

        if mount_state_dir is not None:
            mount_state_dir_abs_path = os.path.join(state_file_dir, mount_state_dir)
            if os.path.isdir(mount_state_dir_abs_path):
                shutil.rmtree(mount_state_dir_abs_path)
            else:
                logging.debug(
                    "Attempt to remove mount state directory %s failed. Directory is not present.",
                    mount_state_dir_abs_path,
                )


def rewrite_state_file(state, state_file_dir, state_file):
    tmp_state_file = os.path.join(state_file_dir, "~%s" % state_file)
    logging.debug(
        "Rewriting state file: writing "
        + str(len(json.dumps(state)))
        + " characters into the state file "
        + str(tmp_state_file)
    )
    with open(tmp_state_file, "w") as f:
        json.dump(state, f)

    os.rename(tmp_state_file, os.path.join(state_file_dir, state_file))


def mark_as_unmounted(state, state_file_dir, state_file, current_time):
    logging.debug("Marking %s as unmounted at %d", state_file, current_time)
    state["unmount_time"] = current_time

    rewrite_state_file(state, state_file_dir, state_file)

    return state


def restart_tls_tunnel(child_procs, state, state_file_dir, state_file):
    if "certificate" in state and not os.path.exists(state["certificate"]):
        logging.error(
            "Cannot restart stunnel because self-signed certificate at %s is missing"
            % state["certificate"]
        )
        return

    try:
        new_tunnel_pid = start_tls_tunnel(
            child_procs, state, state_file_dir, state_file
        )
    except SpawnTimeoutError:
        # Retry on the next poll instead of exiting the watchdog for every mount.
        logging.warning("TLS tunnel for %s did not start, will retry", state_file)
        return
    except TlsPortUnavailableError as e:
        # Every poll retries the restart. Log the refusal as an error once, not on each poll.
        if state.get(TLS_PORT_UNAVAILABLE_LOGGED):
            logging.debug(
                "Still not restarting the TLS tunnel for %s: %s", state_file, e
            )
            return
        logging.error("Not restarting the TLS tunnel for %s: %s", state_file, e)
        state[TLS_PORT_UNAVAILABLE_LOGGED] = True
        rewrite_state_file(state, state_file_dir, state_file)
        return
    state.pop(TLS_PORT_UNAVAILABLE_LOGGED, None)
    state["pid"] = new_tunnel_pid

    logging.debug("Rewriting %s with new pid: %d", state_file, new_tunnel_pid)
    rewrite_state_file(state, state_file_dir, state_file)


def get_local_nfs_client_ports(proc_file=NFS_CLIENTS_PROC_FILE):
    """Return the set of 127.0.0.1 ports the kernel has an NFS client for, or None if unknown."""
    ports = set()
    try:
        with open(proc_file) as f:
            for line in f:
                fields = line.split()
                if len(fields) < 3 or not fields[0].startswith("v"):
                    continue
                if fields[1].lower() != LOCALHOST_HEX_ADDR:
                    continue
                try:
                    ports.add(int(fields[2], 16))
                except ValueError:
                    continue
    except (IOError, OSError) as e:
        if e.errno != errno.ENOENT:
            logging.debug("Unable to read %s: %s", proc_file, e)
        return None
    return ports


def get_port_from_state_file_name(state_file):
    try:
        return int(state_file.rsplit(".", 1)[-1])
    except ValueError:
        return None


def get_kernel_nfs_client_teardown_max_wait_sec(config):
    if not config.has_option(CONFIG_SECTION, KERNEL_NFS_CLIENT_TEARDOWN_MAX_WAIT_ITEM):
        return DEFAULT_KERNEL_NFS_CLIENT_TEARDOWN_MAX_WAIT_SEC
    try:
        value = config.getint(CONFIG_SECTION, KERNEL_NFS_CLIENT_TEARDOWN_MAX_WAIT_ITEM)
    except ValueError:
        value = -1
    if value < 0:
        logging.warning(
            "Invalid %s, using %d",
            KERNEL_NFS_CLIENT_TEARDOWN_MAX_WAIT_ITEM,
            DEFAULT_KERNEL_NFS_CLIENT_TEARDOWN_MAX_WAIT_SEC,
        )
        return DEFAULT_KERNEL_NFS_CLIENT_TEARDOWN_MAX_WAIT_SEC
    return value


def track_kernel_nfs_client(state, state_file_dir, state_file, current_time, present):
    """Record when the kernel NFS client was first seen gone; return that time, or None."""
    if present:
        if KERNEL_NFS_CLIENT_GONE_TIME in state:
            del state[KERNEL_NFS_CLIENT_GONE_TIME]
            rewrite_state_file(state, state_file_dir, state_file)
        return None
    if KERNEL_NFS_CLIENT_GONE_TIME not in state:
        state[KERNEL_NFS_CLIENT_GONE_TIME] = current_time
        rewrite_state_file(state, state_file_dir, state_file)
    return state[KERNEL_NFS_CLIENT_GONE_TIME]


def is_unmount_grace_period_over(
    state,
    state_file_dir,
    state_file,
    current_time,
    unmount_grace_period_sec,
    nfs_client_ports,
    max_wait_sec,
):
    """Return True once an unmounted mount's tunnel can be removed.

    The tunnel is kept for the whole grace period, as it always was. Past it, it is kept while the
    kernel has an NFS client on the mount's port, and for KERNEL_NFS_CLIENT_SETTLE_SEC after the
    client is gone, for at most max_wait_sec. The grace period alone applies when the client list
    cannot speak for the mount: no wait configured, no port, or no list (nfs_client_ports is
    None).
    """
    port = get_port_from_state_file_name(state_file)
    known = max_wait_sec > 0 and port is not None and nfs_client_ports is not None
    if known:
        present = port in nfs_client_ports
        gone_time = track_kernel_nfs_client(
            state, state_file_dir, state_file, current_time, present
        )

    grace_end = state["unmount_time"] + unmount_grace_period_sec
    if current_time <= grace_end:
        return False
    if not known:
        logging.info("Unmount grace period expired for %s", state_file)
        return True

    if current_time >= grace_end + max_wait_sec:
        if present:
            logging.warning(
                "Kernel NFS client on port %d still present %d sec after the unmount grace "
                "period of %s, removing the tunnel anyway",
                port,
                max_wait_sec,
                state_file,
            )
        logging.info("Unmount grace period expired for %s", state_file)
        return True

    if present or current_time - gone_time < KERNEL_NFS_CLIENT_SETTLE_SEC:
        if not state.get(KERNEL_NFS_CLIENT_WAIT_LOGGED):
            logging.info(
                "Unmount grace period expired for %s, keeping the tunnel until the kernel NFS "
                "client on port %d is torn down",
                state_file,
                port,
            )
            state[KERNEL_NFS_CLIENT_WAIT_LOGGED] = True
            rewrite_state_file(state, state_file_dir, state_file)
        return False

    logging.info(
        "Unmount grace period expired for %s, and the kernel NFS client on port %d is gone",
        state_file,
        port,
    )
    return True


def check_efs_mounts(
    config,
    child_procs,
    unmount_grace_period_sec,
    unmount_count_for_consistency,
    state_file_dir=STATE_FILE_DIR,
):
    nfs_mounts = get_current_local_nfs_mounts()
    logging.debug("Current local NFS mounts: %s", list(nfs_mounts.values()))

    state_files = get_state_files(state_file_dir)
    logging.debug(
        'Current state files in "%s": %s', state_file_dir, list(state_files.values())
    )

    max_wait_sec = get_kernel_nfs_client_teardown_max_wait_sec(config)
    # Read at most once per pass: at the first unmounted mount, and not at all without one.
    nfs_client_ports = None
    nfs_client_ports_read = False

    for mount, state_file in state_files.items():
        state_file_path = os.path.join(state_file_dir, state_file)
        with open(state_file_path) as f:
            try:
                state = json.load(f)
            except ValueError:
                logging.exception("Unable to parse json in %s", state_file_path)
                continue

        # Get service type from JSON, default to EFS for backwards compatibility
        service = state.get("service_type", EFS_SERVICE_NAME)

        current_time = time.time()
        if "unmount_time" in state:
            # The held socket is kept until the mount's state is cleaned up: the kernel can
            # still have an NFS client on the port, and if the proxy exits before then, the
            # port must not be free for another process. If the proxy exits in this period,
            # a connection the kernel makes waits unanswered until the cleanup closes the
            # socket.
            if max_wait_sec > 0 and not nfs_client_ports_read:
                nfs_client_ports = get_local_nfs_client_ports()
                nfs_client_ports_read = True
            if is_unmount_grace_period_over(
                state,
                state_file_dir,
                state_file,
                current_time,
                unmount_grace_period_sec,
                nfs_client_ports,
                max_wait_sec,
            ):
                clean_up_mount_state(
                    state_file_dir,
                    state_file,
                    state.get("pid"),
                    state.get("mountStateDir"),
                )
        # For MacOS, if we don't have port from previous system call (nfsstat -F JSON -m mount_point), we ignore the port
        elif mount not in nfs_mounts and (
            not check_if_running_on_macos()
            or mount[: mount.rindex(".")] not in nfs_mounts
        ):
            # Wait 30 seconds before deciding mount no longer exists to prevent race condition
            # of watchdog's reads of nfs mounts and state files.
            if current_time - state.get("mount_time", 0) > UNMOUNT_DIFF_TIME:
                # Ensure we have consistent unmount reads for at least 5 times by default.
                if state.get("unmount_count", 0) > unmount_count_for_consistency:
                    logging.info('No mount found for "%s"', state_file)
                    state = mark_as_unmounted(
                        state, state_file_dir, state_file, current_time
                    )
                else:
                    state["unmount_count"] = state.get("unmount_count", 0) + 1
                    rewrite_state_file(state, state_file_dir, state_file)

        else:
            # Set unmount count to 0 if there were inconsistent reads
            state["unmount_count"] = 0
            rewrite_state_file(state, state_file_dir, state_file)

            if "certificate" in state:
                check_certificate(config, state, state_file_dir, state_file, service)

            if is_mount_stunnel_proc_running(
                state.get("pid"), state_file, state_file_dir
            ):
                claim_listen_socket(state_file, state)
                copy_listen_socket_from_proxy(state_file, state, state_file_dir)
                check_stunnel_health(
                    config, state, state_file_dir, state_file, child_procs, nfs_mounts
                )
            else:
                logging.warning("TLS tunnel for %s is not running", state_file)
                restart_tls_tunnel(child_procs, state, state_file_dir, state_file)

            verify_and_update_readahead(
                nfs_mounts[mount].mountpoint, config, nfs_mounts[mount]
            )

    release_listen_sockets_of_removed_mounts(set(state_files.values()), state_file_dir)


# Only modify read_ahead_kb on Linux kernels affected by the 5.4+ NFS
# readahead default change when optimization is explicitly enabled.
def should_revise_readahead(config):
    if platform.system() != "Linux":
        return False

    if (
        get_linux_kernel_version(len(NFS_READAHEAD_OPTIMIZE_LINUX_KERNEL_MIN_VERSION))
        < NFS_READAHEAD_OPTIMIZE_LINUX_KERNEL_MIN_VERSION
    ):
        return False

    return get_boolean_config_item_value(
        config,
        MOUNT_CONFIG_SECTION,
        OPTIMIZE_READAHEAD_ITEM,
        default_value=False,
    )


# Periodically correct readahead drift after the mount-time write.
def verify_and_update_readahead(mount, config, mount_info):
    try:
        if not should_revise_readahead(config):
            return

        # Use subprocess with timeout to get device number to avoid hanging on os.stat()
        # when NFS mount is stuck (e.g., security group blocks traffic)
        process = popen_with_spawn_deadline(
            ["stat", "-c", "%d", mount],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            close_fds=True,
        )
        try:
            stdout, _ = process.communicate(timeout=2)
            device_number = int(stdout.decode().strip())
            major, minor = decode_device_number(device_number)
        except subprocess.TimeoutExpired:
            process.kill()
            logging.warning(
                "Timeout getting device number for %s, skipping readahead check", mount
            )
            return
        except Exception as e:
            logging.warning("Failed to get device number for %s: %s", mount, e)
            return

        read_ahead_kb_config_file = NFS_READAHEAD_CONFIG_PATH_FORMAT % (major, minor)

        # Use subprocess with timeout to read sysfs to avoid hanging when kernel is stuck
        process = popen_with_spawn_deadline(
            ["cat", read_ahead_kb_config_file],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            close_fds=True,
        )
        try:
            stdout, _ = process.communicate(timeout=2)
            current_readahead_kb = int(stdout.strip())
        except subprocess.TimeoutExpired:
            process.kill()
            logging.warning("Timeout reading readahead for %s, skipping", mount)
            return
        except Exception as e:
            logging.warning("Failed to read readahead for %s: %s", mount, e)
            return

        opts = mount_info.options
        rsize = DEFAULT_RSIZE
        for opt in opts.split(","):
            if opt.startswith("rsize="):
                rsize = int(opt.split("=")[1])
                break

        expected_readahead_kb = int(DEFAULT_NFS_MAX_READAHEAD_MULTIPLIER * rsize / 1024)

        if current_readahead_kb != expected_readahead_kb:
            logging.info(
                "Readahead value incorrect for %s. Expected: %d, Current: %d. Updating...",
                mount,
                expected_readahead_kb,
                current_readahead_kb,
            )
            p = popen_with_spawn_deadline(
                "echo %s > %s" % (expected_readahead_kb, read_ahead_kb_config_file),
                shell=True,
                stderr=subprocess.PIPE,
                stdout=subprocess.DEVNULL,
            )
            try:
                _, error = p.communicate(timeout=2)
            except subprocess.TimeoutExpired:
                p.kill()
                logging.warning("Timeout writing readahead for %s, skipping", mount)
                return
            if p.returncode != 0:
                logging.warning(
                    'Failed to modify read_ahead_kb: %s with returncode: %d, error: "%s".'
                    % (expected_readahead_kb, p.returncode, error.strip())
                )

    except SpawnTimeoutError:
        logging.warning(
            "Readahead check for %s skipped: a command did not start", mount
        )
    except Exception as e:
        logging.warning("Failed to verify/update readahead for %s: %s", mount, str(e))


# https://github.com/torvalds/linux/blob/master/include/linux/kdev_t.h#L48-L49
def decode_device_number(device_number):
    major = (device_number & 0xFFF00) >> 8
    minor = (device_number & 0xFF) | ((device_number >> 12) & 0xFFF00)
    return major, minor


def check_stunnel_health(
    config, state, state_file_dir, state_file, child_procs, nfs_mounts
):
    """
    Check the health of efs-proxy, or stunnel (older versions of efs-utils), by executing `df` on the mountpoint.

    https://github.com/kubernetes-sigs/aws-efs-csi-driver/issues/616 We have seen EFS hanging issue caused
    by stuck stunnel (version: 4.56) process. Apart from checking whether stunnel is running or not, we
    need to check whether the stunnel connection established is healthy periodically.

    The way to check the stunnel health is by `df` the mountpoint, i.e. check the file system information,
    which will trigger a remote GETATTR on the root of the file system. Normally the command will finish
    in 10 milliseconds, thus if the command hang for certain period (defined as 30 sec as of now), the
    stunnel connection is likely to be unhealthy. Watchdog will kill the old stunnel process and restart
    a new one for the unhealthy mount. The health check will run every 5 min since mount.

    Both the command hang timeout and health check interval are configurable in efs-utils config file.
    """
    if not get_boolean_config_item_value(
        config, CONFIG_SECTION, "stunnel_health_check_enabled", default_value=True
    ):
        return

    check_interval_min = get_int_value_from_config_file(
        config,
        "stunnel_health_check_interval_min",
        DEFAULT_STUNNEL_HEALTH_CHECK_INTERVAL_MIN,
    )

    current_time = time.time()

    # The mount_time info in the state file is added in version 1.31.3. It is possible for existing mounts, there are
    # no mount_time in state file, which will cause watchdog to crash. If the information does not exist, we just take
    # current time as the initial mount time of the mount.
    #
    if "mount_time" not in state:
        state["mount_time"] = current_time
        rewrite_state_file(state, state_file_dir, state_file)
        return

    # Only start to perform the stunnel health check after the check interval passed.
    if current_time - state["mount_time"] < check_interval_min * 60:
        return

    last_stunnel_check_time = (
        state["last_stunnel_check_time"] if "last_stunnel_check_time" in state else 0
    )
    if (
        last_stunnel_check_time != 0
        and current_time - last_stunnel_check_time < check_interval_min * 60
    ):
        return

    # We add this mountpoint info in the state file along with this change. It is possible for existing mounts, there
    # are no mountpoint in state file, which will cause watchdog to crash. To handle that case, we need to extract the
    # mountpoint from the state file name, and write that information to state file.
    #
    if "mountpoint" in state:
        mountpoint = state["mountpoint"]
    else:
        mountpoint = get_mountpoint_from_nfs_mounts(state_file, nfs_mounts)
        state["mountpoint"] = mountpoint
        rewrite_state_file(state, state_file_dir, state_file)

    stunnel_pid = state["pid"]

    if sys.platform.startswith("freebsd"):
        # FreeBSD does not probe with `df`. `df` triggers an NFS GETATTR that
        # traverses the whole path (kernel -> efs-proxy -> TLS -> EFS backend),
        # so its latency is dominated by the backend, not the tunnel: a slow or
        # throttled backend makes `df` block past the timeout even though the
        # proxy is perfectly healthy. Reacting to that by SIGKILLing efs-proxy
        # mid-RPC can leave FreeBSD's NFSv4.1 session unrecoverable (nfsbadse),
        # wedging the next `df` in unkillable D-state - the check manufacturing
        # the failure it then reacts to.
        #
        # Instead, probe the proxy directly: a live efs-proxy keeps a persistent
        # ESTABLISHED tcp4 loopback connection to the kernel NFS client, even
        # when the mount is idle. Only restart when the proxy is genuinely gone,
        # confirmed by BOTH signals: no ESTABLISHED socket on its port AND the
        # proxy process no longer running. If sockstat is unavailable we have no
        # evidence of failure, so we do nothing rather than kill on a guess.
        port = os.path.basename(state_file).rsplit(".", 1)[-1]
        established = _freebsd_proxy_port_established(port)
        state["last_stunnel_check_time"] = current_time

        if established or established is None:
            logging.debug(
                "efs-proxy [PID: %s] for tls mount on %s passed health check "
                "(port %s established=%s).",
                stunnel_pid,
                mountpoint,
                port,
                established,
            )
            rewrite_state_file(state, state_file_dir, state_file)
            return

        # No established connection on the proxy's port. Only treat this as a
        # dead proxy if the process is also gone; a live-but-not-serving proxy
        # (e.g. mid-reconnect) is left alone rather than SIGKILLed mid-recovery.
        if is_mount_stunnel_proc_running(stunnel_pid, state_file, state_file_dir):
            logging.warning(
                "efs-proxy [PID: %s] for %s is running but has no established "
                "connection on port %s; leaving it alone (not restarting).",
                stunnel_pid,
                mountpoint,
                port,
            )
            rewrite_state_file(state, state_file_dir, state_file)
            return

        logging.warning(
            "efs-proxy for %s is not running and has no established connection "
            "on port %s, restarting a new efs-proxy process.",
            mountpoint,
            port,
        )
        send_signal_to_running_stunnel_process_group(
            stunnel_pid, state_file, state_file_dir, SIGKILL
        )
        restart_tls_tunnel(child_procs, state, state_file_dir, state_file)
        return

    try:
        process = popen_with_spawn_deadline(
            ["df", mountpoint],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            close_fds=True,
        )
    except SpawnTimeoutError:
        logging.warning("Stunnel health check for %s did not start", mountpoint)
        state["last_stunnel_check_time"] = current_time
        rewrite_state_file(state, state_file_dir, state_file)
        return

    command_timeout_sec = get_int_value_from_config_file(
        config,
        "stunnel_health_check_command_timeout_sec",
        DEFAULT_STUNNEL_HEALTH_CHECK_TIMEOUT_SEC,
    )
    try:
        state["last_stunnel_check_time"] = current_time
        process.communicate(timeout=command_timeout_sec)
        logging.debug(
            "Stunnel [PID: %d] running for tls mount on %s passed health check.",
            stunnel_pid,
            mountpoint,
        )
        rewrite_state_file(state, state_file_dir, state_file)
    except subprocess.TimeoutExpired:
        if send_signal_to_running_stunnel_process_group(
            stunnel_pid, state_file, state_file_dir, SIGKILL
        ):
            logging.warning(
                "Connection timeout for %s after %d sec, SIGKILL has been sent to the potential unhealthy stunnel %s, "
                "restarting a new stunnel process.",
                mountpoint,
                command_timeout_sec,
                stunnel_pid,
            )
            restart_tls_tunnel(child_procs, state, state_file_dir, state_file)
        else:
            logging.warning(
                "Stunnel health check timed out for %s, stunnel [PID: %d] is not running anymore.",
                mountpoint,
                stunnel_pid,
            )
        # The child process is not killed if the timeout expires, so in order to cleanup properly, kill the child
        # process after the timeout.
        #
        process.kill()


# Retrieve the nfs mountpoint with the port information in the mount option
def get_mountpoint_from_nfs_mounts(state_file, nfs_mounts):
    search_pattern = "port={port}".format(
        port=os.path.basename(state_file).split(".")[-1]
    )
    for mount in nfs_mounts.values():
        if search_pattern in mount[3]:
            return mount[1]


def get_int_value_from_config_file(config, config_name, default_config_value):
    val = default_config_value
    try:
        value_from_config = config.get(CONFIG_SECTION, config_name)
        try:
            if int(value_from_config) > 0:
                val = int(value_from_config)
            else:
                logging.debug(
                    '%s value in config file "%s" is lower than 1. Defaulting to %d.',
                    config_name,
                    CONFIG_FILE,
                    default_config_value,
                )
        except ValueError:
            logging.debug(
                'Bad %s, "%s", in config file "%s". Defaulting to %d.',
                config_name,
                value_from_config,
                CONFIG_FILE,
                default_config_value,
            )
    except NoOptionError:
        logging.debug(
            'No %s value in config file "%s". Defaulting to %d.',
            config_name,
            CONFIG_FILE,
            default_config_value,
        )

    return val


def log_worker_threads_restart_hint(command):
    """Explain a pinned-worker-count proxy that dies the moment it is restarted.

    efs-proxy refuses a --worker-threads value above the parallelism available to
    its own process. The watchdog's cgroup need not match the one the mount was
    issued from -- a CPUQuota on amazon-efs-mount-watchdog.service, or a live
    `systemctl set-property`, is enough for them to differ -- so a count accepted
    at mount time can be refused on restart. The proxy writes the reason to
    stderr, which this path sends to DEVNULL, so without this the only trace is
    "Failed to start efs-proxy".

    Deliberately does not print an available-parallelism number: computing it
    here would mean reading only the affinity mask, which ignores any cgroup CPU
    quota and so can disagree with the figure efs-proxy actually used.
    """
    try:
        requested = command[command.index(EFS_PROXY_WORKER_THREADS_OPTION) + 1]
    except (ValueError, IndexError):
        # No pinned count in this command, so this is not the failure mode.
        return

    logging.warning(
        "efs-proxy exited immediately and its command pins %s %s. efs-proxy "
        "refuses a worker count above the parallelism available to its own "
        "process; on restart that is this watchdog service's cgroup, which need "
        "not match the cgroup the mount was issued from. If they differ, lower "
        "or remove efs_proxy_worker_threads in the mount section of "
        "efs-utils.conf and remount.",
        EFS_PROXY_WORKER_THREADS_OPTION,
        requested,
    )


def check_child_procs(child_procs):
    for proc in child_procs:
        proc.poll()
        if proc.returncode is not None:
            logging.warning(
                "Child TLS tunnel process %d has exited, returncode=%d",
                proc.pid,
                proc.returncode,
            )
            child_procs.remove(proc)


def parse_arguments(args=None):
    if args is None:
        args = sys.argv

    if "-h" in args[1:] or "--help" in args[1:]:
        sys.stdout.write("Usage: %s [--version] [-h|--help]\n" % args[0])
        sys.exit(0)

    if "--version" in args[1:]:
        sys.stdout.write("%s Version: %s\n" % (args[0], VERSION))
        sys.exit(0)


def assert_root():
    if os.geteuid() != 0:
        sys.stderr.write("only root can run amazon-efs-mount-watchdog\n")
        sys.exit(1)


def read_config(config_file=CONFIG_FILE):
    try:
        p = ConfigParser.SafeConfigParser()
    except AttributeError:
        p = ConfigParser()
    p.read(config_file)
    return p


def parse_credentials_expiration(expiration):
    """Parse a credential "Expiration" ISO-8601 string into a tz-aware UTC datetime, or None.

    Values are validated at the persist sites, so a failure here (absent or corrupted state) falls
    back to the fixed interval silently.
    """
    if not expiration:
        return None
    try:
        return datetime.strptime(
            expiration, CREDENTIALS_EXPIRATION_DATETIME_FORMAT
        ).replace(tzinfo=timezone.utc)
    except (ValueError, TypeError):
        return None


def get_certificate_refresh_deadline(
    certificate_creation_time,
    renewal_interval_secs,
    credentials_expiration,
):
    """Return the UTC datetime at which the certificate should next be refreshed.

    The deadline is the earliest of:
      - the fixed renewal interval,
      - the credential's expiration, less the safety margin, and
      - the certificate's own NOT_AFTER lifetime, less the safety margin.
    """
    safety_margin = timedelta(minutes=CERT_EXPIRATION_SAFETY_MARGIN_MIN)
    interval_deadline = certificate_creation_time + timedelta(
        seconds=renewal_interval_secs
    )
    cert_ttl_deadline = (
        certificate_creation_time + timedelta(hours=NOT_AFTER_HOURS) - safety_margin
    )
    deadline = min(interval_deadline, cert_ttl_deadline)
    if credentials_expiration is not None:
        deadline = min(deadline, credentials_expiration - safety_margin)
    return deadline


def check_certificate(
    config, state, state_file_dir, state_file, service, base_path=STATE_FILE_DIR
):
    certificate_creation_time = datetime.strptime(
        state["certificateCreationTime"], CERT_DATETIME_FORMAT
    ).replace(tzinfo=timezone.utc)
    certificate_exists = os.path.isfile(state["certificate"])
    certificate_renewal_interval_secs = (
        get_certificate_renewal_interval_mins(config) * 60
    )
    now = get_utc_now()

    # creation instead of NOT_BEFORE datetime is used for refresh of cert because NOT_BEFORE derives from creation datetime
    credentials_expiration = parse_credentials_expiration(
        state.get("certificateExpirationTime")
    )
    refresh_deadline = get_certificate_refresh_deadline(
        certificate_creation_time,
        certificate_renewal_interval_secs,
        credentials_expiration,
    )
    should_refresh_cert = now > refresh_deadline

    if certificate_exists and not should_refresh_cert:
        return

    ap_state = state.get("accessPoint")
    if ap_state and not AP_ID_RE.match(ap_state):
        logging.error(
            'Access Point ID "%s" has been changed in the state file to a malformed format'
            % ap_state
        )
        return

    if not certificate_exists:
        logging.debug(
            "Certificate (at %s) is missing. Recreating self-signed certificate"
            % state["certificate"]
        )
    else:
        logging.debug(
            "Refreshing self-signed certificate (at %s)" % state["certificate"]
        )
        interval_deadline = certificate_creation_time + timedelta(
            seconds=certificate_renewal_interval_secs
        )
        if refresh_deadline < interval_deadline:
            logging.debug(
                "Refreshing %s early: scheduled deadline %s precedes the fixed-interval deadline %s",
                state["certificate"],
                refresh_deadline.strftime(CREDENTIALS_EXPIRATION_DATETIME_FORMAT),
                interval_deadline.strftime(CREDENTIALS_EXPIRATION_DATETIME_FORMAT),
            )

    credentials_source = state.get("awsCredentialsMethod")
    updated_certificate_creation_time, updated_credentials_expiration = (
        recreate_certificate(
            config=config,
            mount_name=state["mountStateDir"],
            common_name=state["commonName"],
            fs_id=state["fsId"],
            credentials_source=credentials_source,
            ap_id=ap_state,
            region=state["region"],
            service=service,
            base_path=base_path,
            use_fips_endpoint=state.get(USE_FIPS_ENDPOINT_STATE_KEY),
        )
    )
    if updated_certificate_creation_time:
        state["certificateCreationTime"] = updated_certificate_creation_time
        # updated_credentials_expiration is pre-validated by create_ca_conf: valid ISO-8601 or None.
        if updated_credentials_expiration:
            state["certificateExpirationTime"] = updated_credentials_expiration
        else:
            state.pop("certificateExpirationTime", None)
        rewrite_state_file(state, state_file_dir, state_file)

        # send SIGHUP to force a reload of the configuration file to trigger the stunnel process to notice the new certificate
        send_signal_to_running_stunnel_process_group(
            state.get("pid"), state_file, state_file_dir, SIGHUP
        )


def send_signal_to_running_stunnel_process_group(
    stunnel_pid, state_file, state_file_dir, signal
):
    """
    Send a signal to the given stunnel_pid if the process running with the pid is the mount stunnel process.

    :param stunnel_pid: The pid in state file.
    :param state_file: The state file path, e.g. fs-deadbeef.mnt.20560.
    :param state_file_dir: The state file dir path, e.g. /var/run/efs.
    :param signal: OS signal send to stunnel process group, e.g. SIGHUP, SIGKILL, SIGTERM.
    """
    if is_mount_stunnel_proc_running(stunnel_pid, state_file, state_file_dir):
        process_group = os.getpgid(stunnel_pid)
        try:
            logging.info(
                "Sending signal %s(%d) to stunnel. PID: %d, group ID: %s",
                signal.name,
                signal.value,
                stunnel_pid,
                process_group,
            )
        except AttributeError:
            # In python3.4, the signal is a int object, so it does not have name and value property
            logging.info(
                "Sending signal(%s) to stunnel. PID: %d, group ID: %s",
                signal,
                stunnel_pid,
                process_group,
            )
        os.killpg(process_group, signal)
        return True
    else:
        logging.warning("TLS tunnel is not running for %s", state_file)
        return False


def create_required_directory(config, directory):
    mode = 0o750
    try:
        mode_str = config.get(CONFIG_SECTION, "state_file_dir_mode")
        try:
            mode = int(mode_str, 8)
        except ValueError:
            logging.warning(
                'Bad state_file_dir_mode "%s" in config file "%s"',
                mode_str,
                CONFIG_FILE,
            )
    except NoOptionError:
        pass

    try:
        os.makedirs(directory, mode)
        logging.debug("Expected %s not found, recreating asset", directory)
    except OSError as e:
        if errno.EEXIST != e.errno or not os.path.isdir(directory):
            raise


def get_client_info(config):
    client_info = {}

    # source key/value pair in config file
    if config.has_option(CLIENT_INFO_SECTION, "source"):
        client_source = config.get(CLIENT_INFO_SECTION, "source")
        if 0 < len(client_source) <= CLIENT_SOURCE_STR_LEN_LIMIT:
            client_info["source"] = client_source
    if not client_info.get("source"):
        if check_if_running_on_macos():
            client_info["source"] = DEFAULT_MACOS_VALUE
        else:
            client_info["source"] = DEFAULT_UNKNOWN_VALUE

    client_info["efs_utils_version"] = VERSION

    return client_info


def recreate_certificate(
    config,
    mount_name,
    common_name,
    fs_id,
    credentials_source,
    ap_id,
    region,
    service,
    base_path=STATE_FILE_DIR,
    use_fips_endpoint: Optional[bool] = None,
):
    """Recreate the mount's self-signed certificate.

    use_fips_endpoint is the mount's recorded FIPS choice; see get_sts_endpoint_url.
    """
    current_time = get_utc_now()
    tls_paths = tls_paths_dictionary(mount_name, base_path)

    certificate_config = os.path.join(tls_paths["mount_dir"], "config.conf")
    certificate_signing_request = os.path.join(tls_paths["mount_dir"], "request.csr")
    certificate = os.path.join(tls_paths["mount_dir"], "certificate.pem")

    ca_dirs_check(config, tls_paths["database_dir"], tls_paths["certs_dir"])
    prune_ca_database(tls_paths)
    ca_supporting_files_check(
        tls_paths["index"],
        tls_paths["index_attr"],
        tls_paths["serial"],
        tls_paths["rand"],
    )

    private_key = check_and_create_private_key(base_path)

    if credentials_source:
        public_key = os.path.join(tls_paths["mount_dir"], "publicKey.pem")
        create_public_key(private_key, public_key)

    client_info = get_client_info(config)
    config_body, credentials_expiration = create_ca_conf(
        config=config,
        config_path=certificate_config,
        common_name=common_name,
        directory=tls_paths["mount_dir"],
        private_key=private_key,
        date=current_time,
        region=region,
        fs_id=fs_id,
        credentials_source=credentials_source,
        service=service,
        ap_id=ap_id,
        client_info=client_info,
        use_fips_endpoint=use_fips_endpoint,
    )

    if not config_body:
        logging.error("Cannot recreate self-signed certificate")
        return None, None

    create_certificate_signing_request(
        certificate_config, private_key, certificate_signing_request
    )

    not_before = get_certificate_timestamp(current_time, minutes=-NOT_BEFORE_MINS)
    not_after = get_certificate_timestamp(current_time, hours=NOT_AFTER_HOURS)

    # Sign into a temporary file so a failed run leaves certificate.pem untouched.
    new_certificate = certificate + ".new"
    cmd = (
        "openssl ca -startdate %s -enddate %s -selfsign -batch -notext -config %s -in %s -out %s"
        % (
            not_before,
            not_after,
            certificate_config,
            certificate_signing_request,
            new_certificate,
        )
    )
    result = subprocess_call(
        cmd, "Failed to create self-signed client-side certificate"
    )
    if (
        result is None
        or not os.path.isfile(new_certificate)
        or os.path.getsize(new_certificate) == 0
    ):
        logging.error(
            "Cannot recreate self-signed certificate at %s, keeping the current one",
            certificate,
        )
        check_and_remove_file(new_certificate)
        return None, None

    try:
        os.rename(new_certificate, certificate)
    except OSError as e:
        logging.error(
            "Cannot replace %s with the renewed certificate, keeping the current one: %s",
            certificate,
            e,
        )
        check_and_remove_file(new_certificate)
        return None, None
    return current_time.strftime(CERT_DATETIME_FORMAT), credentials_expiration


def prune_ca_database(tls_paths):
    """Remove the files `openssl ca` writes besides certificate.pem.

    Nothing reads them: the tunnel uses certificate.pem only, and this CA never revokes
    certificates or issues CRLs. `serial` is kept so serial numbers keep increasing.
    """
    certs_dir = tls_paths["certs_dir"]
    try:
        archived = [name for name in os.listdir(certs_dir) if name.endswith(".pem")]
        for name in archived:
            os.remove(os.path.join(certs_dir, name))
        open(tls_paths["index"], "w").close()
        for path in (tls_paths["index"], tls_paths["index_attr"], tls_paths["serial"]):
            check_and_remove_file(path + ".old")
    except OSError as e:
        logging.warning(
            "Could not prune the CA database in %s: %s", tls_paths["mount_dir"], e
        )
        return
    if archived:
        logging.debug(
            "Removed %d archived certificate(s) from %s", len(archived), certs_dir
        )


def get_private_key_path():
    """Wrapped for mocking purposes in unit tests"""
    return PRIVATE_KEY_FILE


def check_and_create_private_key(base_path=STATE_FILE_DIR):
    # Creating RSA private keys is slow, so we will create one private key and allow mounts to share it.
    # This means, however, that we have to include a locking mechanism to ensure that the private key is
    # atomically created, as mounts occurring in parallel may try to create the key simultaneously.
    # The key should have been created during mounting, but the watchdog will recreate the private key if
    # it is missing.
    key = get_private_key_path()

    @contextmanager
    def open_lock_file():
        lock_file = os.path.join(base_path, "efs-utils-lock")
        f = os.open(lock_file, os.O_CREAT | os.O_DSYNC | os.O_EXCL | os.O_RDWR)
        try:
            lock_file_contents = "PID: %s" % os.getpid()
            os.write(f, lock_file_contents.encode("utf-8"))
            yield f
        finally:
            check_and_remove_lock_file(lock_file, f)

    def do_with_lock(function):
        while True:
            try:
                with open_lock_file():
                    return function()
            except OSError as e:
                if e.errno == errno.EEXIST:
                    logging.info(
                        "Failed to take out private key creation lock, sleeping %s (s)"
                        % DEFAULT_TIMEOUT
                    )
                    time.sleep(DEFAULT_TIMEOUT)
                else:
                    # errno.ENOENT: No such file or directory, errno.EBADF: Bad file descriptor
                    if e.errno == errno.ENOENT or e.errno == errno.EBADF:
                        logging.debug(
                            "lock file does not exist or Bad file descriptor, The file is already removed nothing to do."
                        )
                    else:
                        raise Exception(
                            "Could not remove lock file unexpected exception: %s", e
                        )

    def generate_key():
        if os.path.isfile(key):
            # If the openssl genpkey command is interrupted or isn't successful,
            # it will leave behind an empty file.
            if os.path.getsize(key) == 0:
                logging.warning("Purging empty private key file")
                os.remove(key)
            else:
                return

        cmd = (
            "openssl genpkey -algorithm RSA -out %s -pkeyopt rsa_keygen_bits:3072" % key
        )
        subprocess_call(cmd, "Failed to create private key")
        read_only_mode = 0o400
        os.chmod(key, read_only_mode)

    do_with_lock(generate_key)
    return key


def create_certificate_signing_request(config_path, key_path, csr_path):
    cmd = "openssl req -new -config %s -key %s -out %s" % (
        config_path,
        key_path,
        csr_path,
    )
    subprocess_call(cmd, "Failed to create certificate signing request (csr)")


def create_ca_conf(
    config,
    config_path,
    common_name,
    directory,
    private_key,
    date,
    region,
    fs_id,
    credentials_source,
    service,
    ap_id=None,
    client_info=None,
    use_fips_endpoint: Optional[bool] = None,
):
    """Populate ca/req configuration file with fresh configurations at every mount since SigV4 signature can change

    Returns a (full_config_body, credentials_expiration) tuple. credentials_expiration is the
    credential's "Expiration" as a valid ISO-8601 string when the source provides a usable one,
    else None (absent, or present but unparseable). It lets the caller schedule the next refresh
    before the embedded credential expires. On failure returns (None, None).

    use_fips_endpoint is the mount's recorded FIPS choice; see get_sts_endpoint_url.
    """
    public_key_path = os.path.join(directory, "publicKey.pem")
    security_credentials = (
        get_aws_security_credentials(
            config=config,
            credentials_source=credentials_source,
            region=region,
            use_fips_endpoint=use_fips_endpoint,
        )
        if credentials_source
        else ""
    )

    if credentials_source and security_credentials is None:
        logging.error(
            "Failed to retrieve AWS security credentials using lookup method: %s",
            credentials_source,
        )
        return None, None

    credentials_expiration = (
        security_credentials.get("Expiration") if security_credentials else None
    )

    # Validate the expiration once, here, so the caller can persist the returned value without
    # re-checking it: it is normalized to a valid ISO-8601 string or None.
    if credentials_expiration:
        parsed_expiration = parse_credentials_expiration(credentials_expiration)
        if parsed_expiration is None:
            # Present but unparseable: mint the cert, but drop the value so the refresh falls back
            # to the fixed interval (can't schedule against a timestamp we can't read).
            logging.warning(
                'Credential expiration "%s" is not valid ISO-8601; certificate refresh will fall '
                "back to the fixed interval",
                credentials_expiration,
            )
            credentials_expiration = None
        elif parsed_expiration <= date:
            # A cert minted from already-expired credentials would be rejected on the next
            # handshake; treat expired creds as a fetch failure rather than minting a doomed cert.
            logging.error(
                "Credential source returned already-expired credentials (expired %s); not "
                "generating a certificate",
                credentials_expiration,
            )
            return None, None
    elif security_credentials:
        logging.debug(
            "No expiration available for these credentials; certificate refresh falls back to "
            "the fixed interval"
        )

    ca_extension_body = ca_extension_builder(
        ap_id, security_credentials, fs_id, client_info
    )
    efs_client_auth_body = (
        efs_client_auth_builder(
            public_key_path,
            security_credentials["AccessKeyId"],
            security_credentials["SecretAccessKey"],
            date,
            region,
            fs_id,
            service,
            security_credentials["Token"],
        )
        if credentials_source
        else ""
    )
    if credentials_source and not efs_client_auth_body:
        logging.error(
            "Failed to create AWS SigV4 signature section for OpenSSL config. Public Key path: %s",
            public_key_path,
        )
        return None, None
    efs_client_info_body = efs_client_info_builder(client_info) if client_info else ""
    full_config_body = CA_CONFIG_BODY % (
        directory,
        private_key,
        common_name,
        ca_extension_body,
        efs_client_auth_body,
        efs_client_info_body,
    )

    with open(config_path, "w") as f:
        f.write(full_config_body)

    return full_config_body, credentials_expiration


def ca_extension_builder(ap_id, security_credentials, fs_id, client_info):
    ca_extension_str = "[ v3_ca ]\nsubjectKeyIdentifier = hash"
    if ap_id:
        ca_extension_str += "\n1.3.6.1.4.1.4843.7.1 = ASN1:UTF8String:" + ap_id
    if security_credentials:
        ca_extension_str += "\n1.3.6.1.4.1.4843.7.2 = ASN1:SEQUENCE:efs_client_auth"

    ca_extension_str += "\n1.3.6.1.4.1.4843.7.3 = ASN1:UTF8String:" + fs_id
    if client_info:
        ca_extension_str += "\n1.3.6.1.4.1.4843.7.4 = ASN1:SEQUENCE:efs_client_info"

    return ca_extension_str


def efs_client_auth_builder(
    public_key_path,
    access_key_id,
    secret_access_key,
    date,
    region,
    fs_id,
    service,
    session_token=None,
):
    public_key_hash = get_public_key_sha1(public_key_path)

    if not public_key_hash:
        return None

    canonical_request = create_canonical_request(
        public_key_hash, date, access_key_id, region, fs_id, service, session_token
    )
    string_to_sign = create_string_to_sign(canonical_request, date, region, service)
    signature = calculate_signature(
        string_to_sign, date, secret_access_key, region, service
    )

    # Reject a malformed credential before use. In the long-lived watchdog, skip
    # just this refresh (return None; the caller logs and moves on) rather than
    # fatal_error, which would stop cert refresh for every mount on the host.
    if not ACCESS_KEY_ID_RE.match(access_key_id):
        logging.error("accessKeyId is malformed; skipping SigV4 signature section")
        return None
    if session_token and not SESSION_TOKEN_RE.match(session_token):
        logging.error("sessionToken is malformed; skipping SigV4 signature section")
        return None

    efs_client_auth_str = "[ efs_client_auth ]"
    efs_client_auth_str += "\naccessKeyId = UTF8String:" + access_key_id
    efs_client_auth_str += "\nsignature = OCTETSTRING:" + signature
    efs_client_auth_str += "\nsigv4DateTime = UTCTIME:" + date.strftime(
        CERT_DATETIME_FORMAT
    )

    if session_token:
        efs_client_auth_str += "\nsessionToken = EXPLICIT:0,UTF8String:" + session_token

    return efs_client_auth_str


def efs_client_info_builder(client_info):
    efs_client_info_str = "[ efs_client_info ]"
    for key, value in client_info.items():
        efs_client_info_str += "\n%s = UTF8String: %s" % (key, value)
    return efs_client_info_str


def create_public_key(private_key, public_key):
    cmd = "openssl rsa -in %s -outform PEM -pubout -out %s" % (private_key, public_key)
    subprocess_call(cmd, "Failed to create public key")


class SpawnTimeoutError(OSError):
    """A child process did not reach exec() within the spawn deadline."""

    def __init__(self, message, process=None):
        super().__init__(message)
        self.process = process


_EXECUTE_CHILD_CODE = subprocess.Popen._execute_child.__code__


def _raise_spawn_timeout(signum, frame):
    # Only fire while Popen is waiting for the child to exec.
    while frame is not None:
        if frame.f_code is _EXECUTE_CHILD_CODE:
            raise SpawnTimeoutError(
                "child process did not exec within the spawn deadline",
                process=frame.f_locals.get("self"),
            )
        frame = frame.f_back


def _prefer_posix_spawn(args, kwargs):
    """Rewrite Popen() arguments so subprocess uses posix_spawn() when it can.

    A posix_spawn() child shares the parent's memory and runs no fork handlers or
    LD_PRELOAD exec wrappers, so it cannot get stuck on an inherited lock. subprocess
    needs an absolute executable and close_fds=False for that path; Python opens
    file descriptors non-inheritable, so closing them is not needed.
    """
    if not getattr(subprocess, "_USE_POSIX_SPAWN", False) or any(
        kwargs.get(option)
        for option in ("preexec_fn", "start_new_session", "cwd", "pass_fds")
    ):
        return args, kwargs

    if not kwargs.get("shell") and args and not os.path.dirname(args[0]):
        resolved = shutil.which(args[0])
        if not resolved:
            return args, kwargs
        args = [resolved] + list(args[1:])
    return args, dict(kwargs, close_fds=False)


def popen_with_spawn_deadline(args, spawn_timeout_sec=SPAWN_TIMEOUT_SEC, **kwargs):
    """Popen() that raises SpawnTimeoutError if the child does not exec in time.

    Popen() blocks until the child execs, so a child stuck after fork (e.g. on a
    lock inherited from an LD_PRELOAD library's thread) would hang the poll loop.
    Uses SIGALRM, so it only applies on the main thread with no other timer armed.
    """
    args, kwargs = _prefer_posix_spawn(args, kwargs)

    if (
        threading.current_thread() is not threading.main_thread()
        or signal.getitimer(signal.ITIMER_REAL)[0] > 0
    ):
        return subprocess.Popen(args, **kwargs)

    previous_handler = signal.signal(signal.SIGALRM, _raise_spawn_timeout)
    try:
        signal.setitimer(signal.ITIMER_REAL, spawn_timeout_sec)
        try:
            return subprocess.Popen(args, **kwargs)
        finally:
            signal.setitimer(signal.ITIMER_REAL, 0)
    except SpawnTimeoutError as e:
        _kill_unexeced_child(e.process, args, spawn_timeout_sec)
        raise
    finally:
        signal.signal(signal.SIGALRM, previous_handler)


def _kill_unexeced_child(process, args, spawn_timeout_sec):
    pid = getattr(process, "pid", None)
    if not pid:
        logging.error(
            "Child process for %s did not exec within %s sec and could not be identified",
            args,
            spawn_timeout_sec,
        )
        return

    logging.error(
        "Child process %s for %s did not exec within %s sec, killing it",
        pid,
        args,
        spawn_timeout_sec,
    )
    try:
        os.kill(pid, SIGKILL)
    except OSError as e:
        logging.warning("Failed to kill child process %s: %s", pid, e)
        return

    deadline = time.monotonic() + SPAWN_KILL_REAP_TIMEOUT_SEC
    while True:
        try:
            reaped_pid, _ = os.waitpid(pid, os.WNOHANG)
        except ChildProcessError:
            return
        if reaped_pid == pid:
            process.returncode = -SIGKILL
            return
        if time.monotonic() >= deadline:
            # Popen.__del__ or a later Popen() reaps it once it exits.
            logging.warning("Killed child process %s has not exited yet", pid)
            return
        time.sleep(0.05)


def subprocess_call(cmd, error_message):
    """Helper method to run shell openssl command and to handle response error messages"""
    try:
        process = popen_with_spawn_deadline(
            cmd.split(), stdout=subprocess.PIPE, stderr=subprocess.PIPE, close_fds=True
        )
    except SpawnTimeoutError:
        logging.error("%s. Command %s did not start", error_message, cmd)
        return None
    try:
        output, err = process.communicate(timeout=OPENSSL_TIMEOUT_SEC)
    except subprocess.TimeoutExpired:
        logging.error("%s. Command %s timed out", error_message, cmd)
        process.kill()
        process.communicate()
        return None
    rc = process.poll()
    if rc != 0:
        logging.debug(
            '%s. Command %s failed, rc=%s, stdout="%s", stderr="%s"',
            error_message,
            cmd,
            rc,
            output,
            err,
        )
    else:
        return output, err


def ca_dirs_check(config, database_dir, certs_dir):
    """Check if mount's database and certs directories exist and if not, create directories (also create all intermediate
    directories if they don't exist)."""
    if not os.path.exists(database_dir):
        create_required_directory(config, database_dir)
    if not os.path.exists(certs_dir):
        create_required_directory(config, certs_dir)


def ca_supporting_files_check(index_path, index_attr_path, serial_path, rand_path):
    """Create all supporting openssl ca and req files if they're not present in their respective directories"""

    def _recreate_file_warning(path):
        logging.warning("Expected %s not found, recreating file", path)

    if not os.path.isfile(index_path):
        open(index_path, "w").close()
        _recreate_file_warning(index_path)
    # An empty index.txt.attr makes openssl default to unique_subject = yes.
    if not os.path.isfile(index_attr_path) or os.path.getsize(index_attr_path) == 0:
        with open(index_attr_path, "w+") as f:
            f.write("unique_subject = no")
        _recreate_file_warning(index_attr_path)
    if not os.path.isfile(serial_path):
        with open(serial_path, "w+") as f:
            f.write("00")
        _recreate_file_warning(serial_path)
    if not os.path.isfile(rand_path):
        open(rand_path, "w").close()
        _recreate_file_warning(rand_path)


def tls_paths_dictionary(mount_name, base_path=STATE_FILE_DIR):
    tls_dict = {
        "mount_dir": os.path.join(base_path, mount_name),
        "database_dir": os.path.join(base_path, mount_name, "database"),
        "certs_dir": os.path.join(base_path, mount_name, "certs"),
        "index": os.path.join(base_path, mount_name, "database/index.txt"),
        "index_attr": os.path.join(base_path, mount_name, "database/index.txt.attr"),
        "serial": os.path.join(base_path, mount_name, "database/serial"),
        "rand": os.path.join(base_path, mount_name, "database/.rand"),
    }

    return tls_dict


def get_public_key_sha1(public_key):
    # truncating public key to remove the header and footer '-----(BEGIN|END) PUBLIC KEY-----'
    with open(public_key, "r") as f:
        lines = f.readlines()
        lines = lines[1:-1]

    key = "".join(lines)
    key = bytearray(base64.b64decode(key))

    # Parse the public key to pull out the actual key material by looking for the key BIT STRING
    # Example:
    #     0:d=0  hl=4 l= 418 cons: SEQUENCE
    #     4:d=1  hl=2 l=  13 cons: SEQUENCE
    #     6:d=2  hl=2 l=   9 prim: OBJECT            :rsaEncryption
    #    17:d=2  hl=2 l=   0 prim: NULL
    #    19:d=1  hl=4 l= 399 prim: BIT STRING
    cmd = "openssl asn1parse -inform PEM -in %s" % public_key
    result = subprocess_call(
        cmd, "Unable to ASN1 parse public key file, %s, correctly" % public_key
    )
    if result is None:
        return None
    output, err = result

    key_line = ""
    for line in output.splitlines():
        if "BIT STRING" in line.decode("utf-8"):
            key_line = line.decode("utf-8")

    if not key_line:
        logging.error("Public key file, %s, is incorrectly formatted", public_key)
        return None

    key_line = key_line.replace(" ", "")

    # DER encoding TLV (Tag, Length, Value)
    # - the first octet (byte) is the tag (type)
    # - the next octets are the length - "definite form"
    #   - the first octet always has the high order bit (8) set to 1
    #   - the remaining 127 bits are used to encode the number of octets that follow
    #   - the following octets encode, as big-endian, the length (which may be 0) as a number of octets
    # - the remaining octets are the "value" aka content
    #
    # For a BIT STRING, the first octet of the value is used to signify the number of unused bits that exist in the last
    # content byte. Note that this is explicitly excluded from the SubjectKeyIdentifier hash, per
    # https://tools.ietf.org/html/rfc5280#section-4.2.1.2
    #
    # Example:
    #   0382018f00...<subjectPublicKey>
    #   - 03 - BIT STRING tag
    #   - 82 - 2 length octets to follow (ignore high order bit)
    #   - 018f - length of 399
    #   - 00 - no unused bits in the last content byte
    offset = int(key_line.split(":")[0])
    key = key[offset:]

    num_length_octets = key[1] & 0b01111111

    # Exclude the tag (1), length (1 + num_length_octets), and number of unused bits (1)
    offset = 1 + 1 + num_length_octets + 1
    key = key[offset:]

    sha1 = hashlib.sha1()
    sha1.update(key)

    return sha1.hexdigest()


def create_canonical_request(
    public_key_hash, date, access_key, region, fs_id, service, session_token=None
):
    """
    Create a Canonical Request - https://docs.aws.amazon.com/general/latest/gr/sigv4-create-canonical-request.html
    """
    formatted_datetime = date.strftime(SIGV4_DATETIME_FORMAT)
    credential = quote_plus(
        access_key + "/" + get_credential_scope(date, region, service)
    )

    request = HTTP_REQUEST_METHOD + "\n"
    request += CANONICAL_URI + "\n"
    request += (
        create_canonical_query_string(
            public_key_hash, credential, formatted_datetime, session_token
        )
        + "\n"
    )
    request += CANONICAL_HEADERS % fs_id + "\n"
    request += SIGNED_HEADERS + "\n"

    sha256 = hashlib.sha256()
    sha256.update(REQUEST_PAYLOAD.encode())
    request += sha256.hexdigest()

    return request


def create_canonical_query_string(
    public_key_hash, credential, formatted_datetime, session_token=None
):
    canonical_query_params = {
        "Action": "Connect",
        # Public key hash is included in canonical request to tie the signature to a specific key pair to avoid replay attacks
        "PublicKeyHash": quote_plus(public_key_hash),
        "X-Amz-Algorithm": ALGORITHM,
        "X-Amz-Credential": credential,
        "X-Amz-Date": quote_plus(formatted_datetime),
        "X-Amz-Expires": 86400,
        "X-Amz-SignedHeaders": SIGNED_HEADERS,
    }

    if session_token:
        canonical_query_params["X-Amz-Security-Token"] = quote_plus(session_token)

    # Cannot use urllib.urlencode because it replaces the %s's
    return "&".join(
        ["%s=%s" % (k, v) for k, v in sorted(canonical_query_params.items())]
    )


def create_string_to_sign(canonical_request, date, region, service):
    """
    Create a String to Sign - https://docs.aws.amazon.com/general/latest/gr/sigv4-create-string-to-sign.html
    """
    string_to_sign = ALGORITHM + "\n"
    string_to_sign += date.strftime(SIGV4_DATETIME_FORMAT) + "\n"
    string_to_sign += get_credential_scope(date, region, service) + "\n"

    sha256 = hashlib.sha256()
    sha256.update(canonical_request.encode())
    string_to_sign += sha256.hexdigest()

    return string_to_sign


def calculate_signature(string_to_sign, date, secret_access_key, region, service):
    """
    Calculate the Signature - https://docs.aws.amazon.com/general/latest/gr/sigv4-calculate-signature.html
    """

    def _sign(key, msg):
        return hmac.new(key, msg.encode("utf-8"), hashlib.sha256)

    key_date = _sign(
        ("AWS4" + secret_access_key).encode("utf-8"), date.strftime(DATE_ONLY_FORMAT)
    ).digest()
    add_region = _sign(key_date, region).digest()
    add_service = _sign(add_region, service).digest()
    signing_key = _sign(add_service, "aws4_request").digest()

    return _sign(signing_key, string_to_sign).hexdigest()


def get_certificate_renewal_interval_mins(config):
    interval = DEFAULT_REFRESH_SELF_SIGNED_CERT_INTERVAL_MIN
    try:
        mins_from_config = config.get(CONFIG_SECTION, "tls_cert_renewal_interval_min")
        try:
            if int(mins_from_config) > 0:
                interval = int(mins_from_config)
            else:
                logging.warning(
                    'tls_cert_renewal_interval_min value in config file "%s" is lower than 1 minute. Defaulting '
                    "to %d minutes.",
                    CONFIG_FILE,
                    DEFAULT_REFRESH_SELF_SIGNED_CERT_INTERVAL_MIN,
                )
        except ValueError:
            logging.warning(
                'Bad tls_cert_renewal_interval_min value, "%s", in config file "%s". Defaulting to %d minutes.',
                mins_from_config,
                CONFIG_FILE,
                DEFAULT_REFRESH_SELF_SIGNED_CERT_INTERVAL_MIN,
            )
    except NoOptionError:
        logging.warning(
            'No tls_cert_renewal_interval_min value in config file "%s". Defaulting to %d minutes.',
            CONFIG_FILE,
            DEFAULT_REFRESH_SELF_SIGNED_CERT_INTERVAL_MIN,
        )

    return interval


def get_credential_scope(date, region, service):
    return "/".join([date.strftime(DATE_ONLY_FORMAT), region, service, AWS4_REQUEST])


def get_certificate_timestamp(current_time, **kwargs):
    updated_time = current_time + timedelta(**kwargs)
    return updated_time.strftime(CERT_DATETIME_FORMAT)


def get_utc_now():
    """
    Wrapped for patching purposes in unit tests
    """
    return datetime.now(timezone.utc)


def check_process_name_and_state(pid):
    """Return `(name, state)` for `pid`, or `(None, None)` if it cannot be read.

    Reads /proc/<pid>/stat, never /proc/<pid>/cmdline: a cmdline read enters the
    target's address space and can block forever on a wedged process. `state` is
    the run state, and is None on macOS, which has no procfs. FreeBSD uses ps(1).
    """
    if check_if_running_on_macos():
        return _check_process_name_and_state_macos(pid)
    if sys.platform.startswith("freebsd"):
        return _check_process_name_and_state_freebsd(pid)

    try:
        with open(PROC_STAT_PATH_FORMAT % pid, "rb") as f:
            stat_line = f.read()
    except OSError as e:
        # The process exited, or the pid was never valid.
        logging.debug("Could not read the stat file of pid %s: %s", pid, e)
        return None, None

    # Field 2 is the name in parentheses and may contain parentheses itself, so it
    # ends at the LAST ')'. Splitting on the first is spoofable via prctl.
    name_start = stat_line.find(b"(")
    name_end = stat_line.rfind(b")")
    if name_start == -1 or name_end < name_start:
        logging.debug(
            "Unexpected content in the stat file of pid %s: %s", pid, stat_line
        )
        return None, None

    # Field 3 is the run state: the first token after the name, taken by splitting
    # rather than a fixed offset so it does not depend on the kernel's spacing.
    fields_after_name = stat_line[name_end + 1 :].split()
    state = fields_after_name[0] if fields_after_name else None

    return stat_line[name_start + 1 : name_end], state


def _check_process_name_and_state_macos(pid):
    p = subprocess.Popen(
        ["ps", "-p", str(pid), "-o", "command="],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        close_fds=True,
    )
    try:
        return p.communicate(timeout=PROCESS_NAME_TIMEOUT_SEC)[0], None
    except subprocess.TimeoutExpired:
        p.kill()
        p.communicate()
        logging.warning(
            "Timed out after %ss looking up the name of process %s",
            PROCESS_NAME_TIMEOUT_SEC,
            pid,
        )
        return None, None


# FreeBSD procfs has no stat file and is often not mounted. ps(1) reads
# comm and state from kinfo_proc, without entering the target's address space.
def _check_process_name_and_state_freebsd(pid):
    p = subprocess.Popen(
        ["ps", "-p", str(pid), "-o", "comm=", "-o", "state="],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        close_fds=True,
    )
    try:
        out = p.communicate(timeout=PROCESS_NAME_TIMEOUT_SEC)[0]
    except subprocess.TimeoutExpired:
        p.kill()
        p.communicate()
        logging.warning(
            "Timed out after %ss looking up the name of process %s",
            PROCESS_NAME_TIMEOUT_SEC,
            pid,
        )
        return None, None

    fields = out.strip().rsplit(None, 1)
    if len(fields) != 2:
        return None, None
    # The state's first letter is the run state, e.g. Z in "Z+".
    return fields[0], fields[1][:1]


def check_if_running_on_macos():
    return sys.platform == "darwin"


def check_and_remove_file(path):
    try:
        os.remove(path)
        logging.debug("Removed %s successfully", path)
    except OSError as e:
        if e.errno != errno.ENOENT:
            logging.debug("Could not remove %s. Unexpected exception: %s", path, e)
        else:
            logging.debug("%s does not exist, nothing to do", path)


def check_and_remove_lock_file(path, file):
    """
    There is a possibility of having a race condition as the lock file is getting deleted in both efs_utils_common and watchdog,
    so creating a function in order to check whether the path exist or not before removing the lock file.
    """
    try:
        os.close(file)
        os.remove(path)
        logging.debug("Removed %s successfully", path)
    except OSError as e:
        if not (e.errno == errno.ENOENT or e.errno == errno.EBADF):
            raise Exception("Could not remove %s. Unexpected exception: %s", path, e)
        else:
            logging.debug(
                "%s does not exist, The file is already removed nothing to do", path
            )


def clean_up_certificate_lock_file(state_file_dir=STATE_FILE_DIR):
    """
    Cleans up private key lock file 'efs-utils-lock' left behind by a previous process attempting to create private key
    and efs-csi-driver is restarted. Once driver restarts, a new mount/watchdog process will fail to create private key
    since contents of `STATE_FILE_DIR` is persisted on a node across driver pod restarts.
    """
    lock_file = os.path.join(state_file_dir, "efs-utils-lock")
    logging.debug("Removing private key file")
    check_and_remove_file(lock_file)


def clean_up_previous_tunnel_pids(state_file_dir=STATE_FILE_DIR):
    """
    Cleans up efs-proxy/stunnel pids created by mount watchdog spawned by a previous efs-csi-driver
    pod after driver restart, upgrade, or crash. This method attempts to clean PIDs from persisted
    state files after efs-csi-driver restart to ensure watchdog creates a new tunnel.
    """
    reconcile_orphaned_temp_state_files(state_file_dir)

    state_files = get_state_files(state_file_dir)
    logging.debug(
        'Persisted state files in "%s": %s', state_file_dir, list(state_files.values())
    )

    for state_file in state_files.values():
        state_file_path = os.path.join(state_file_dir, state_file)
        with open(state_file_path) as f:
            try:
                state = json.load(f)
            except ValueError:
                logging.exception("Unable to parse json in %s", state_file_path)
                continue

            try:
                pid = state["pid"]
            except KeyError:
                logging.debug("No PID found in state file %s", state_file)
                continue

            process_name, process_state = check_process_name_and_state(pid)

            # A zombie's name still matches, so it must not count as active.
            if (
                process_name
                and ("stunnel" in str(process_name) or "efs-proxy" in str(process_name))
                and process_state not in DEAD_RUN_STATES
            ):
                logging.debug(
                    "PID %s in state file %s is active. Skipping clean up",
                    pid,
                    state_file,
                )
                continue

            state.pop("pid")
            logging.debug("Cleaning up pid %s in state file %s", pid, state_file)

            rewrite_state_file(state, state_file_dir, state_file)


def main():
    parse_arguments()
    assert_root()

    config = read_config()
    bootstrap_logging(config)

    child_procs = []

    if get_boolean_config_item_value(
        config, CONFIG_SECTION, "enabled", default_value=True, emit_warning_message=True
    ):
        logging.info(
            "amazon-efs-mount-watchdog, version %s, is enabled and started", VERSION
        )
        poll_interval_sec = config.getint(CONFIG_SECTION, "poll_interval_sec")

        if config.has_option(CONFIG_SECTION, "unmount_count_for_consistency"):
            unmount_count_for_consistency = config.getint(
                CONFIG_SECTION, "unmount_count_for_consistency"
            )
        else:
            unmount_count_for_consistency = DEFAULT_UNMOUNT_COUNT_FOR_CONSISTENCY

        unmount_grace_period_sec = config.getint(
            CONFIG_SECTION, "unmount_grace_period_sec"
        )

        clean_up_previous_tunnel_pids()
        clean_up_certificate_lock_file()
        # So that the handoff socket exists before the first mount, which then need not wait.
        try:
            create_required_directory(config, STATE_FILE_DIR)
        except OSError as e:
            logging.warning("Cannot create %s: %s", STATE_FILE_DIR, e)
        listen_socket_handoff = open_listen_socket_handoff()

        while True:
            config = read_config()

            listen_socket_handoff = reopen_listen_socket_handoff_if_needed(
                listen_socket_handoff
            )
            receive_handed_off_listen_sockets(listen_socket_handoff)
            reconcile_orphaned_temp_state_files()
            check_efs_mounts(
                config,
                child_procs,
                unmount_grace_period_sec,
                unmount_count_for_consistency,
            )
            check_child_procs(child_procs)

            time.sleep(poll_interval_sec)
    else:
        logging.info("amazon-efs-mount-watchdog is not enabled")


if "__main__" == __name__:
    main()
