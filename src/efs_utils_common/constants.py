#!/usr/bin/env python3
#
# Copyright 2017-2018 Amazon.com, Inc. and its affiliates. All Rights Reserved.
#
# Licensed under the MIT License. See the LICENSE accompanying this file
# for the specific language governing permissions and limitations under
# the License.


import os
import pwd
import re

VERSION = "4.0.2"

AMAZON_LINUX_2_RELEASE_ID = "Amazon Linux release 2 (Karoo)"
AMAZON_LINUX_2_PRETTY_NAME = "Amazon Linux 2"
AMAZON_LINUX_2_RELEASE_VERSIONS = [
    AMAZON_LINUX_2_RELEASE_ID,
    AMAZON_LINUX_2_PRETTY_NAME,
]

CLONE_NEWNET = 0x40000000
CONFIG_FILE = "/etc/amazon/efs/efs-utils.conf"
S3FILES_CONFIG_FILE = "/etc/amazon/efs/s3files-utils.conf"
CONFIG_SECTION = "mount"
PROXY_CONFIG_SECTION = "proxy"
DEFAULT_PROXY_LOGGING_LEVEL = "INFO"
DEFAULT_PROXY_LOGGING_MAX_BYTES = 1048576
DEFAULT_PROXY_LOGGING_FILE_COUNT = 10
CLIENT_INFO_SECTION = "client-info"
CLIENT_SOURCE_STR_LEN_LIMIT = 100
# Cloudwatchlog agent dict includes cloudwatchlog botocore client, cloudwatchlog group name, cloudwatchlog stream name
CLOUDWATCH_LOG_SECTION = "cloudwatch-log"
DEFAULT_CLOUDWATCH_LOG_GROUP = "/aws/efs/utils"
DEFAULT_FALLBACK_ENABLED = True
DEFAULT_UNKNOWN_VALUE = "unknown"
# 50ms
DEFAULT_TIMEOUT = 0.05
DEFAULT_MACOS_VALUE = "macos"
DEFAULT_GET_AWS_EC2_METADATA_TOKEN_RETRY_COUNT = 3
# Outage retries end this long after the first failed IMDS read of a mount began.
IMDS_OUTAGE_RETRY_WINDOW_SEC = 5
IMDS_OUTAGE_RETRY_FIRST_DELAY_SEC = 0.5
DEFAULT_NFS_MOUNT_COMMAND_RETRY_COUNT = 3
DEFAULT_NFS_MOUNT_COMMAND_TIMEOUT_SEC = 15
DISABLE_FETCH_EC2_METADATA_TOKEN_ITEM = "disable_fetch_ec2_metadata_token"
URL_REQUEST_TIMEOUT_ITEM = "url_request_timeout_sec"
DEFAULT_URL_REQUEST_TIMEOUT_SEC = 1
FALLBACK_TO_MOUNT_TARGET_IP_ADDRESS_ITEM = (
    "fall_back_to_mount_target_ip_address_enabled"
)
CONNECTION_MODE_ITEM = "connection_mode"
CONNECTION_MODE_AUTO = "auto"
CONNECTION_MODE_MOUNT_TARGET = "mount_target"
# Also the endpoint_mode value passed to efs-proxy.
CONNECTION_MODE_ENDPOINT = "endpoint"
# Also accepted for connection_mode, and read as CONNECTION_MODE_ENDPOINT.
CONNECTION_MODE_ENDPOINTS = "endpoints"
CONNECTION_MODES = [
    CONNECTION_MODE_AUTO,
    CONNECTION_MODE_MOUNT_TARGET,
    CONNECTION_MODE_ENDPOINT,
]
ENDPOINT_IP_ADDRESS_FAMILY_ITEM = "endpoint_ip_address_family"
ENDPOINT_IP_ADDRESS_FAMILY_AUTO = "auto"
ENDPOINT_IP_ADDRESS_FAMILY_IPV4 = "ipv4"
ENDPOINT_IP_ADDRESS_FAMILY_IPV6 = "ipv6"
ENDPOINT_IP_ADDRESS_FAMILIES = [
    ENDPOINT_IP_ADDRESS_FAMILY_AUTO,
    ENDPOINT_IP_ADDRESS_FAMILY_IPV4,
    ENDPOINT_IP_ADDRESS_FAMILY_IPV6,
]
NETWORK_ORIGIN_AWS = "AWS_NETWORK"
NETWORK_ORIGIN_EXTERNAL = "EXTERNAL_NETWORK"
ENDPOINTS_OUTSIDE_REGION_ERROR = (
    "Mounting via endpoint from outside of the AWS region of your file system is "
    "unsupported due to performance reasons."
)
NETWORK_ORIGIN_ITEM = "network_origin"
RETRYABLE_ERRORS = ["reset by peer"]
OPTIMIZE_READAHEAD_ITEM = "optimize_readahead"

LOG_DIR = "/var/log/amazon/efs"
LOG_FILE = "mount.log"

STATE_FILE_DIR = "/var/run/efs"

PRIVATE_KEY_FILE = "/etc/amazon/efs/privateKey.pem"
# Client private key types, selected by the client_key_type option, mapped to their openssl genpkey arguments.
# The RSA key uses PRIVATE_KEY_FILE, which every efs-utils release reads. Each other type has its own file
# (privateKey-<type>.pem), so a rollback to an older release never finds a non-RSA key at PRIVATE_KEY_FILE.
# ec_param_enc:named_curve is required: OpenSSL 1.0.2 (Amazon Linux 2) otherwise writes the curve as explicit
# parameters, which TLS libraries reject.
CLIENT_KEY_TYPE_RSA3072 = "rsa3072"
CLIENT_KEY_TYPE_P384 = "p384"
DEFAULT_CLIENT_KEY_TYPE = CLIENT_KEY_TYPE_RSA3072
CLIENT_KEY_GENPKEY_ARGS = {
    CLIENT_KEY_TYPE_RSA3072: ["-algorithm", "RSA", "-pkeyopt", "rsa_keygen_bits:3072"],
    CLIENT_KEY_TYPE_P384: [
        "-algorithm",
        "EC",
        "-pkeyopt",
        "ec_paramgen_curve:P-384",
        "-pkeyopt",
        "ec_param_enc:named_curve",
    ],
}
DATE_ONLY_FORMAT = "%Y%m%d"
SIGV4_DATETIME_FORMAT = "%Y%m%dT%H%M%SZ"
CERT_DATETIME_FORMAT = "%y%m%d%H%M%SZ"

AWS_CREDENTIALS_FILE = os.path.expanduser(
    os.path.join("~" + pwd.getpwuid(os.getuid()).pw_name, ".aws", "credentials")
)
AWS_CONFIG_FILE = os.path.expanduser(
    os.path.join("~" + pwd.getpwuid(os.getuid()).pw_name, ".aws", "config")
)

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

CREDENTIALS_KEYS = ["AccessKeyId", "SecretAccessKey", "Token"]
ECS_TASK_METADATA_API = "http://169.254.170.2"
STS_ENDPOINT_URL_FORMAT: str = "https://{host}.{region}.{dns_name_suffix}/"
STS_HOST: str = "sts"
STS_FIPS_HOST: str = "sts-fips"
# GovCloud's standard STS endpoint is its FIPS endpoint; it has no sts-fips host.
GOVCLOUD_REGION_PREFIX: str = "us-gov-"
# The regions that have FIPS endpoints: the US (GovCloud included) and Canada,
# per https://aws.amazon.com/compliance/fips/. Outside them a FIPS mount logs a
# warning, and its web identity STS call uses the standard endpoint.
# The annotation is a string: a module-level annotation is evaluated at import
# time, and tuple[...] is not subscriptable before Python 3.9.
FIPS_REGION_PREFIXES: "tuple[str, ...]" = (
    "us-",
    "ca-",
)
FIPS_REGIONS_HELP_URL: str = "https://aws.amazon.com/compliance/fips/"
# The state file key that records whether a mount's STS calls use the FIPS endpoint.
# The watchdog reads it through its own copy, kept in sync by value.
USE_FIPS_ENDPOINT_STATE_KEY: str = "useFipsEndpoint"
INSTANCE_METADATA_TOKEN_URL = "http://169.254.169.254/latest/api/token"
INSTANCE_METADATA_SERVICE_URL = (
    "http://169.254.169.254/latest/dynamic/instance-identity/document/"
)
INSTANCE_METADATA_SERVICE_AZ_ID_URL = (
    "http://169.254.169.254/latest/meta-data/placement/availability-zone-id"
)
INSTANCE_IAM_URL = "http://169.254.169.254/latest/meta-data/iam/security-credentials/"
NAMED_PROFILE_HELP_URL = (
    "https://docs.aws.amazon.com/cli/latest/userguide/cli-configure-profiles.html"
)
CONFIG_FILE_SETTINGS_HELP_URL = (
    "https://docs.aws.amazon.com/cli/latest/userguide/cli-configure-files.html"
    "#cli-configure-files-settings"
)

SECURITY_CREDS_ECS_URI_HELP_URL = (
    "https://docs.aws.amazon.com/AmazonECS/latest/developerguide/task-iam-roles.html"
)
SECURITY_CREDS_WEBIDENTITY_HELP_URL = "https://docs.aws.amazon.com/eks/latest/userguide/iam-roles-for-service-accounts.html"
SECURITY_CREDS_IAM_ROLE_HELP_URL = (
    "https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/iam-roles-for-amazon-ec2.html"
)

DEFAULT_STUNNEL_VERIFY_LEVEL = 2
DEFAULT_STUNNEL_CAFILE = "/etc/amazon/efs/efs-utils.crt"

LEGACY_STUNNEL_MOUNT_OPTION = "stunnel"

NFS_MOUNT_OPTION = "nfs"

# Logged when a mount selects stunnel for a reason the caller can undo (macOS is silent).
_LEGACY_STUNNEL_MODE_WARNING_PREFIX = (
    "This mount uses legacy stunnel mode instead of efs-proxy. EFS recommends efs-proxy "
    "for the latest feature and per-client throughput improvements. "
)
LEGACY_STUNNEL_MODE_WARNING_STUNNEL_OPTION = (
    _LEGACY_STUNNEL_MODE_WARNING_PREFIX
    + "Remove the 'stunnel' mount option to mount with efs-proxy."
)
LEGACY_STUNNEL_MODE_WARNING_OCSP = (
    _LEGACY_STUNNEL_MODE_WARNING_PREFIX
    + "efs-proxy does not support OCSP; to mount with efs-proxy, remove the 'ocsp' mount "
    "option and set stunnel_check_cert_validity = false in %s." % CONFIG_FILE
)

NOT_BEFORE_MINS = 15
NOT_AFTER_HOURS = 3

EFS_PROXY_TLS_OPTION = "--tls"
EFS_PROXY_NO_READ_BYPASS_OPTION = "--no-direct-s3-read"
EFS_PROXY_WORKER_THREADS_OPTION = "--worker-threads"
EFS_PROXY_LISTEN_FD_OPTION = "--listen-fd"

# Unix socket in STATE_FILE_DIR on which the watchdog receives each efs-proxy mount's
# listening socket, so it can keep the mount's loopback port bound while the proxy is down.
# The watchdog keeps its own copy of this name.
LISTEN_SOCKET_HANDOFF_NAME = "watchdog-listen-sockets.sock"
# How long mount.efs waits for the watchdog to open that socket, when mount.efs has just
# started the watchdog. Otherwise it tries once.
LISTEN_SOCKET_HANDOFF_WAIT_SEC = 1.0
# Bounds a connect or send to a watchdog that does not read.
LISTEN_SOCKET_HANDOFF_CONNECT_TIMEOUT_SEC = 1.0
# The watchdog's section of the config file.
WATCHDOG_CONFIG_SECTION = "mount-watchdog"

# Optional [mount] item selecting how many Tokio worker threads each efs-proxy
# process starts. Left unset, efs-proxy keeps its own default of one worker per
# visible CPU, so omitting the item preserves existing behavior exactly.
EFS_PROXY_WORKER_THREADS_ITEM = "efs_proxy_worker_threads"

NON_NFS_OPTIONS = [
    "accesspoint",
    "awscredsuri",
    "awsprofile",
    "az",
    "azid",
    "cafile",
    "iam",
    "mounttargetip",
    "netns",
    "noocsp",
    "notls",
    "ocsp",
    "region",
    "tls",
    "tlsport",
    "verify",
    "rolearn",
    "jwtpath",
    "crossaccount",
    LEGACY_STUNNEL_MOUNT_OPTION,
    NFS_MOUNT_OPTION,
    "nodirects3read",
    "nos3readcache",
    "endpoint_mode",
    "client_az",
]

UNSUPPORTED_OPTIONS = ["capath"]

WATCHDOG_SERVICE = "amazon-efs-mount-watchdog"
# MacOS instances use plist files. This files needs to be loaded on launchctl (init system of MacOS)
WATCHDOG_SERVICE_PLIST_PATH = "/Library/LaunchDaemons/amazon-efs-mount-watchdog.plist"
SYSTEM_RELEASE_PATH = "/etc/system-release"
OS_RELEASE_PATH = "/etc/os-release"
MACOS_BIG_SUR_RELEASE = "macOS-11"
MACOS_MONTEREY_RELEASE = "macOS-12"
MACOS_VENTURA_RELEASE = "macOS-13"
MACOS_SONOMA_RELEASE = "macOS-14"
MACOS_SEQUOIA_RELEASE = "macOS-15"
MACOS_TAHOE_RELEASE = "macOS-26"
MACOS_GOLDEN_GATE_RELEASE = "macOS-27"


# Multiplier for max read ahead buffer size
# Set default as 15 aligning with prior linux kernel 5.4
DEFAULT_NFS_MAX_READAHEAD_MULTIPLIER = 15
NFS_READAHEAD_CONFIG_PATH_FORMAT = "/sys/class/bdi/%s:%s/read_ahead_kb"
NFS_READAHEAD_OPTIMIZE_LINUX_KERNEL_MIN_VERSION = [5, 4]

# MacOS does not support the property of Socket SO_BINDTODEVICE in stunnel configuration
SKIP_NO_SO_BINDTODEVICE_RELEASES = [
    MACOS_BIG_SUR_RELEASE,
    MACOS_MONTEREY_RELEASE,
    MACOS_VENTURA_RELEASE,
    MACOS_SONOMA_RELEASE,
    MACOS_SEQUOIA_RELEASE,
    MACOS_TAHOE_RELEASE,
    MACOS_GOLDEN_GATE_RELEASE,
]

MAC_OS_PLATFORM_LIST = ["darwin"]
# MacOS Versions : Golden Gate - 27.*, Tahoe - 25.*, Sequoia - 24.*, Sonoma - 23.*, Ventura - 22.*, Monterey - 21.*, Big Sur - 20.*, Catalina - 19.*, Mojave - 18.*. Catalina and Mojave are not supported for now
MAC_OS_SUPPORTED_VERSION_LIST = ["20", "21", "22", "23", "24", "25", "27"]

AWS_FIPS_ENDPOINT_CONFIG_ENV = "AWS_USE_FIPS_ENDPOINT"
ECS_URI_ENV = "AWS_CONTAINER_CREDENTIALS_RELATIVE_URI"
WEB_IDENTITY_ROLE_ARN_ENV = "AWS_ROLE_ARN"
WEB_IDENTITY_TOKEN_FILE_ENV = "AWS_WEB_IDENTITY_TOKEN_FILE"

ECS_FARGATE_CLIENT_IDENTIFIER = "ecs.fargate"

AWS_CONTAINER_CREDS_FULL_URI_ENV = "AWS_CONTAINER_CREDENTIALS_FULL_URI"
AWS_CONTAINER_AUTH_TOKEN_FILE_ENV = "AWS_CONTAINER_AUTHORIZATION_TOKEN_FILE"

MOUNT_TYPE_EFS = "EFS"
MOUNT_TYPE_S3FILES = "S3Files"
PROXY_MODE_EFS_PROXY = "efs-proxy"
PROXY_MODE_STUNNEL = "stunnel"

AP_REGEX_PATTERN = re.compile("^fsap-[0-9a-f]{17}$")
FS_ID_REGEX_PATTERN = re.compile("^(?P<fs_id>fs-[0-9a-f]+)$")
FS_ARN_DEVICE_REGEX_TEMPLATE = (
    r"^(?P<arn>arn:(?P<partition>aws[-a-z]*):"
    r"(?P<service>%s):"
    r"(?P<region>[a-z0-9-]+):"
    r"(?P<account>\d{12}):"
    r"file-system/(?P<fs_id>fs-[0-9a-f]+))"
    r"(?::(?P<path>.*))?$"
)

# accessKeyId and sessionToken must match the STS credential grammar exactly:
# one line, no whitespace or control characters. \A...\Z (not ^...$) also
# rejects a trailing newline.
#
# Access key IDs (AKIA/ASIA...) per the STS Credentials.AccessKeyId grammar:
# length 16-128, pattern [\w] = [A-Za-z0-9_] ("any upper- or lowercase letter
# or digit"). We match the documented grammar rather than the observed
# uppercase-only form so a docs-valid key is never wrongly rejected; the \A...\Z
# anchors still reject newlines and control characters.
ACCESS_KEY_ID_REGEX_PATTERN = re.compile(r"\A[A-Za-z0-9_]{16,128}\Z")
# STS session tokens are base64url-ish (base64 alphabet plus padding).
SESSION_TOKEN_REGEX_PATTERN = re.compile(r"\A[A-Za-z0-9+/=_-]+\Z")

# rolearn and jwtpath must each be a single line with no control characters.
# \A...\Z (not ^...$) also rejects a trailing newline.
#
# rolearn: an IAM role ARN. The partition is left open (aws, aws-cn, aws-us-gov,
# aws-iso*, ...); the role path/name uses the IAM character set plus "/".
ROLEARN_REGEX_PATTERN = re.compile(
    r"\Aarn:aws[a-z0-9-]*:iam::[0-9]{12}:role/[a-zA-Z0-9+=,.@_/-]+\Z"
)
# jwtpath: an absolute path, restricted to a config-safe set (no space/comma/"=").
JWTPATH_REGEX_PATTERN = re.compile(r"\A/[a-zA-Z0-9._/-]+\Z")

# Backstop at the serialization chokepoint: config lines are unescaped "k = v", so
# no value (from any source) may contain a control character. Rejects C0, DEL,
# and C1.
CONFIG_CONTROL_CHAR_PATTERN = re.compile(r"[\x00-\x1f\x7f-\x9f]")

EFS_SERVICE_NAME = "elasticfilesystem"
S3FILES_SERVICE_NAME = "s3files"

# Environment variables that point the EFS / S3 Files API at another endpoint, for testing.
SERVICE_API_ENDPOINT_URL_ENV = {
    EFS_SERVICE_NAME: "AWS_ENDPOINT_URL_EFS",
    S3FILES_SERVICE_NAME: "AWS_ENDPOINT_URL_S3FILES",
}
FS_ARN_PREFIX = "arn:aws"
