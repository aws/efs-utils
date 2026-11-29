#!/usr/bin/env python3
#
# Copyright 2017-2018 Amazon.com, Inc. and its affiliates. All Rights Reserved.
#
# Licensed under the MIT License. See the LICENSE accompanying this file
# for the specific language governing permissions and limitations under
# the License.


class FallbackException(Exception):
    """Exception raised for errors happens when dns resolve and fallback to mount target ip address attempt both fail

    Attributes:
        message -- explanation of the error
    """

    def __init__(self, message):
        self.message = message
        super().__init__(self.message)


class MountTargetUnreachableException(FallbackException):
    """Raised when the fallback lookup finds a mount target IP address that cannot be connected to

    Attributes:
        ip_address -- the mount target ip address that could not be connected to
        message -- explanation of the error
    """

    def __init__(self, ip_address, message):
        self.ip_address = ip_address
        super().__init__(message)
