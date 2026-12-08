#
# Copyright 2017-2018 Amazon.com, Inc. and its affiliates. All Rights Reserved.
#
# Licensed under the MIT License. See the LICENSE accompanying this file
# for the specific language governing permissions and limitations under
# the License.
#

import pytest

import watchdog


@pytest.fixture(autouse=True)
def no_socket_copies_from_real_processes():
    """Keep check_efs_mounts tests from copying sockets out of real processes by their pid.

    Tests of the copy turn it back on by setting the reason to None.
    """
    previous = watchdog.pidfd_getfd_unavailable_reason
    watchdog.pidfd_getfd_unavailable_reason = "disabled in unit tests"
    yield
    watchdog.pidfd_getfd_unavailable_reason = previous
