# Copyright 2017-2018 Amazon.com, Inc. and its affiliates. All Rights Reserved.
#
# Licensed under the MIT License. See the LICENSE accompanying this file
# for the specific language governing permissions and limitations under
# the License.
import array
import os
import socket
import sys

import pytest

import efs_utils_common.constants as constants
import efs_utils_common.proxy as proxy

pytestmark = pytest.mark.skipif(
    sys.platform != "linux", reason="the listening socket handoff is Linux only"
)

STATE_FILE = "fs-deadbeef.mnt.20049"


@pytest.fixture
def watchdog_server(tmpdir):
    """A Unix socket where the watchdog would receive listening sockets."""
    server = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    server.bind(os.path.join(str(tmpdir), constants.LISTEN_SOCKET_HANDOFF_NAME))
    server.listen(8)
    yield server
    server.close()


@pytest.fixture
def listen_sock():
    sock = socket.socket()
    sock.bind(("127.0.0.1", 0))
    yield sock
    sock.close()


def _receive(server):
    conn, _ = server.accept()
    try:
        fds = array.array("i")
        message, ancdata, _, _ = conn.recvmsg(255, socket.CMSG_SPACE(fds.itemsize))
        for level, kind, data in ancdata:
            if level == socket.SOL_SOCKET and kind == socket.SCM_RIGHTS:
                fds.frombytes(data[: len(data) - len(data) % fds.itemsize])
        return message.decode(), [socket.socket(fileno=fd) for fd in fds]
    finally:
        conn.close()


def _cannot_bind(port):
    sock = socket.socket()
    try:
        sock.bind(("127.0.0.1", port))
        return False
    except OSError:
        return True
    finally:
        sock.close()


def test_the_watchdog_receives_the_same_socket(
    mocker, tmpdir, watchdog_server, listen_sock
):
    mocker.patch("efs_utils_common.proxy.get_peer_uid", return_value=0)
    port = listen_sock.getsockname()[1]

    assert proxy.hand_listen_socket_to_watchdog(listen_sock, STATE_FILE, str(tmpdir))

    state_file, socks = _receive(watchdog_server)
    assert STATE_FILE == state_file
    assert 1 == len(socks)
    received = socks[0]
    try:
        assert ("127.0.0.1", port) == received.getsockname()
        # The watchdog's copy keeps the port bound after the mount helper's is closed.
        listen_sock.close()
        assert _cannot_bind(port)
    finally:
        received.close()
    assert not _cannot_bind(port)


def test_the_socket_is_not_handed_to_a_watchdog_not_run_by_root(
    mocker, tmpdir, watchdog_server, listen_sock
):
    mocker.patch("efs_utils_common.proxy.get_peer_uid", return_value=1000)

    assert not proxy.hand_listen_socket_to_watchdog(
        listen_sock, STATE_FILE, str(tmpdir)
    )

    watchdog_server.setblocking(False)
    conn, _ = watchdog_server.accept()
    try:
        conn.setblocking(False)
        message, ancdata, _, _ = conn.recvmsg(255, socket.CMSG_SPACE(4))
        assert b"" == message
        assert [] == ancdata
    finally:
        conn.close()


def test_the_peer_uid_is_read_from_the_connection(tmpdir, watchdog_server):
    conn = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    try:
        conn.connect(watchdog_server.getsockname())
        assert os.getuid() == proxy.get_peer_uid(conn)
    finally:
        conn.close()


def test_no_watchdog_socket_fails_at_once_without_a_wait(mocker, tmpdir, listen_sock):
    sleep_mock = mocker.patch("time.sleep")

    assert not proxy.hand_listen_socket_to_watchdog(
        listen_sock, STATE_FILE, str(tmpdir)
    )
    sleep_mock.assert_not_called()


def test_no_watchdog_socket_gives_up_after_the_wait(mocker, tmpdir, listen_sock):
    sleep_mock = mocker.patch("time.sleep")

    assert not proxy.hand_listen_socket_to_watchdog(
        listen_sock, STATE_FILE, str(tmpdir), wait_sec=0.2
    )
    assert sleep_mock.called


def test_a_watchdog_that_starts_late_still_receives_the_socket(
    mocker, tmpdir, listen_sock
):
    mocker.patch("efs_utils_common.proxy.get_peer_uid", return_value=0)
    path = os.path.join(str(tmpdir), constants.LISTEN_SOCKET_HANDOFF_NAME)
    server = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)

    def start_watchdog(_):
        if not os.path.exists(path):
            server.bind(path)
            server.listen(8)

    mocker.patch("time.sleep", side_effect=start_watchdog)
    try:
        assert proxy.hand_listen_socket_to_watchdog(
            listen_sock, STATE_FILE, str(tmpdir), wait_sec=1
        )
        _, socks = _receive(server)
        for sock in socks:
            sock.close()
    finally:
        server.close()


def test_an_unexpected_error_does_not_fail_the_mount(mocker, tmpdir, listen_sock):
    mocker.patch("socket.socket.connect", side_effect=PermissionError("denied"))

    assert not proxy.hand_listen_socket_to_watchdog(
        listen_sock, STATE_FILE, str(tmpdir)
    )


def test_not_linux_hands_nothing_over(mocker, tmpdir, listen_sock):
    mocker.patch("sys.platform", "darwin")

    assert not proxy.hand_listen_socket_to_watchdog(
        listen_sock, STATE_FILE, str(tmpdir)
    )
