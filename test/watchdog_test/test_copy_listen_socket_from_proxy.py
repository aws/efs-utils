#
# Copyright 2017-2018 Amazon.com, Inc. and its affiliates. All Rights Reserved.
#
# Licensed under the MIT License. See the LICENSE accompanying this file
# for the specific language governing permissions and limitations under
# the License.
#

import errno
import logging
import os
import socket
import subprocess
import sys

import pytest

import watchdog

pytestmark = pytest.mark.skipif(
    sys.platform != "linux", reason="copying listening sockets is Linux only"
)

PROXY_CMD = ["/sbin/efs-proxy", "/var/run/efs/stunnel-config.fs-deadbeef.mnt.20000"]

# Stands in for efs-proxy: listens on a free loopback port, prints it, and waits.
PROXY_SCRIPT = """
import socket, sys, time
s = socket.socket()
s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
s.bind(("127.0.0.1", 0))
s.listen(8)
print(s.getsockname()[1], flush=True)
time.sleep(60)
"""


@pytest.fixture(autouse=True)
def copies_enabled_and_no_held_sockets():
    watchdog.pidfd_getfd_unavailable_reason = None
    watchdog.held_listen_sockets.clear()
    watchdog.claimed_listen_sockets.clear()
    yield
    for held in watchdog.held_listen_sockets.values():
        held.sock.close()
    watchdog.held_listen_sockets.clear()
    watchdog.claimed_listen_sockets.clear()


@pytest.fixture
def proxy():
    process = subprocess.Popen(
        [sys.executable, "-I", "-c", PROXY_SCRIPT], stdout=subprocess.PIPE
    )
    port = int(process.stdout.readline())
    yield process, port
    process.kill()
    process.wait()
    process.stdout.close()


@pytest.fixture
def proxy_checks_pass(mocker):
    mocker.patch("watchdog.is_mount_stunnel_proc_running", return_value=True)
    mocker.patch("watchdog.is_recorded_proxy_pid_stale", return_value=False)


def _state_file(port):
    return "fs-deadbeef.mnt.%d" % port


def _state(port, pid):
    return {"cmd": list(PROXY_CMD), "tls_port": port, "pid": pid}


def _bind_fails(port, option=None):
    sock = socket.socket()
    try:
        if option is not None:
            sock.setsockopt(socket.SOL_SOCKET, option, 1)
        sock.bind(("127.0.0.1", port))
        return False
    except OSError:
        return True
    finally:
        sock.close()


def _copy(port, pid, tmpdir):
    watchdog.copy_listen_socket_from_proxy(
        _state_file(port), _state(port, pid), str(tmpdir)
    )
    if watchdog.pidfd_getfd_unavailable_reason is not None:
        pytest.skip(
            "pidfd_getfd is unavailable here: %s"
            % watchdog.pidfd_getfd_unavailable_reason
        )


def test_socket_copied_from_a_running_proxy_keeps_the_port_after_the_proxy_exits(
    proxy, proxy_checks_pass, tmpdir
):
    process, port = proxy

    _copy(port, process.pid, tmpdir)

    assert _state_file(port) in watchdog.held_listen_sockets
    assert _state_file(port) in watchdog.claimed_listen_sockets
    process.kill()
    process.wait()
    for option in (None, socket.SO_REUSEADDR, socket.SO_REUSEPORT):
        assert _bind_fails(port, option)
    # A connection made while the proxy is down waits for the restarted proxy.
    client = socket.create_connection(("127.0.0.1", port), timeout=1)
    client.close()


def test_copied_socket_is_not_inherited_by_processes_the_watchdog_starts(
    proxy, proxy_checks_pass, tmpdir
):
    process, port = proxy

    _copy(port, process.pid, tmpdir)

    held = watchdog.held_listen_sockets[_state_file(port)].sock
    assert not os.get_inheritable(held.fileno())


def test_no_copy_when_the_pid_is_no_longer_the_mounts_proxy(proxy, mocker, tmpdir):
    process, port = proxy
    mocker.patch("watchdog.is_mount_stunnel_proc_running", return_value=False)

    watchdog.copy_listen_socket_from_proxy(
        _state_file(port), _state(port, process.pid), str(tmpdir)
    )

    assert {} == watchdog.held_listen_sockets


def test_no_copy_for_a_mount_whose_socket_is_held(mocker, tmpdir):
    open_mock = mocker.patch("watchdog.pidfd_open")
    sock = socket.socket()
    watchdog.hold_listen_socket(_state_file(20000), sock, 20000)

    watchdog.copy_listen_socket_from_proxy(
        _state_file(20000), _state(20000, 4321), str(tmpdir)
    )

    open_mock.assert_not_called()


def test_no_copy_for_stunnel(mocker, tmpdir):
    open_mock = mocker.patch("watchdog.pidfd_open")
    state = {"cmd": ["/usr/bin/stunnel", "conf"], "tls_port": 20000, "pid": 4321}

    watchdog.copy_listen_socket_from_proxy(_state_file(20000), state, str(tmpdir))

    open_mock.assert_not_called()


@pytest.mark.parametrize("err", [errno.ENOSYS, errno.EPERM])
def test_unsupported_or_denied_copy_is_given_up_and_logged_once(
    mocker, tmpdir, caplog, err
):
    open_mock = mocker.patch(
        "watchdog.pidfd_open", side_effect=OSError(err, os.strerror(err))
    )
    caplog.set_level(logging.INFO)

    for _ in range(3):
        watchdog.copy_listen_socket_from_proxy(
            _state_file(20000), _state(20000, 4321), str(tmpdir)
        )

    assert 1 == open_mock.call_count
    assert watchdog.pidfd_getfd_unavailable_reason is not None
    assert 1 == sum(
        "Cannot copy listening sockets" in r.getMessage() for r in caplog.records
    )


def test_a_proxy_that_exited_does_not_disable_copies(mocker, tmpdir):
    mocker.patch(
        "watchdog.pidfd_open",
        side_effect=OSError(errno.ESRCH, os.strerror(errno.ESRCH)),
    )

    watchdog.copy_listen_socket_from_proxy(
        _state_file(20000), _state(20000, 4321), str(tmpdir)
    )

    assert watchdog.pidfd_getfd_unavailable_reason is None


def test_copied_socket_on_another_port_is_closed_not_held(
    mocker, proxy_checks_pass, tmpdir
):
    other = socket.socket()
    other.bind(("127.0.0.1", 0))
    other.listen(1)
    mocker.patch("watchdog.pidfd_open", return_value=os.open(os.devnull, os.O_RDONLY))
    mocker.patch("watchdog.find_listening_socket_inode", return_value=1)
    mocker.patch("watchdog.find_fd_of_socket", return_value=5)
    copy = os.dup(other.fileno())
    mocker.patch("watchdog.pidfd_getfd", return_value=copy)
    try:
        watchdog.copy_listen_socket_from_proxy(
            _state_file(20000), _state(20000, 4321), str(tmpdir)
        )

        assert {} == watchdog.held_listen_sockets
        with pytest.raises(OSError):
            os.fstat(copy)
    finally:
        other.close()


def test_listening_socket_inode_and_fd_are_found_for_the_port():
    sock = socket.socket()
    sock.bind(("127.0.0.1", 0))
    sock.listen(1)
    try:
        port = sock.getsockname()[1]
        inode = watchdog.find_listening_socket_inode(port)

        assert os.fstat(sock.fileno()).st_ino == inode
        assert sock.fileno() == watchdog.find_fd_of_socket(os.getpid(), inode)
    finally:
        sock.close()


def test_a_bound_socket_that_does_not_listen_is_not_found():
    sock = socket.socket()
    sock.bind(("127.0.0.1", 0))
    try:
        assert watchdog.find_listening_socket_inode(sock.getsockname()[1]) is None
    finally:
        sock.close()


def test_listening_socket_inode_from_a_proc_file(tmpdir):
    proc_file = tmpdir.join("tcp")
    proc_file.write(
        "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt"
        "   uid  timeout inode\n"
        "   0: 0100007F:4E20 00000000:0000 0A 00000000:00000000 00:00000000 00000000"
        "     0        0 12345 1 0000000000000000 100 0 0 10 0\n"
        "   1: 0100007F:4E21 0100007F:4E20 01 00000000:00000000 00:00000000 00000000"
        "     0        0 99999 1 0000000000000000 100 0 0 10 0\n"
    )

    assert 12345 == watchdog.find_listening_socket_inode(20000, str(proc_file))
    assert watchdog.find_listening_socket_inode(20001, str(proc_file)) is None
    assert watchdog.find_listening_socket_inode(20000, str(tmpdir.join("none"))) is None
