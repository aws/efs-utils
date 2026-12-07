# Copyright 2017-2018 Amazon.com, Inc. and its affiliates. All Rights Reserved.
#
# Licensed under the MIT License. See the LICENSE accompanying this file
# for the specific language governing permissions and limitations under
# the License.
import errno
import logging
import os
import shutil
import socket
import stat
import struct
import subprocess
import sys
from unittest.mock import MagicMock

import pytest

import watchdog

pytestmark = pytest.mark.skipif(
    sys.platform != "linux", reason="holding listening sockets is Linux only"
)

PROXY_CMD = ["/sbin/efs-proxy", "/var/run/efs/stunnel-config.fs-deadbeef.mnt.20000"]


@pytest.fixture(autouse=True)
def clear_held_sockets():
    watchdog.held_listen_sockets.clear()
    watchdog.claimed_listen_sockets.clear()
    yield
    for held in watchdog.held_listen_sockets.values():
        held.sock.close()
    watchdog.held_listen_sockets.clear()
    watchdog.claimed_listen_sockets.clear()


@pytest.fixture
def handoff(tmpdir, mocker):
    mocker.patch("watchdog.get_peer_uid", return_value=0)
    server = watchdog.open_listen_socket_handoff(str(tmpdir))
    assert server is not None
    yield server
    server.close()


def _listening_proxy_socket():
    """Stands in for the socket the mount helper binds and efs-proxy listens on."""
    sock = socket.socket()
    sock.bind(("127.0.0.1", 0))
    sock.listen(8)
    return sock


def _state_file(port):
    return "fs-deadbeef.mnt.%d" % port


def _state(port, cmd=PROXY_CMD):
    return {"cmd": list(cmd), "tls_port": port}


def _send(server, message, fds):
    client = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    try:
        client.connect(server.getsockname())
        ancdata = []
        if fds:
            ancdata = [
                (
                    socket.SOL_SOCKET,
                    socket.SCM_RIGHTS,
                    struct.pack("%di" % len(fds), *fds),
                )
            ]
        client.sendmsg([message], ancdata)
    finally:
        client.close()


def _hand_over(server, sock, state_file):
    _send(server, state_file.encode(), [sock.fileno()])
    watchdog.receive_handed_off_listen_sockets(server)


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


def test_handoff_socket_is_only_accessible_to_its_owner(tmpdir, handoff):
    path = os.path.join(str(tmpdir), watchdog.LISTEN_SOCKET_HANDOFF_NAME)
    assert stat.S_ISSOCK(os.stat(path).st_mode)
    assert 0o600 == stat.S_IMODE(os.stat(path).st_mode)


def test_handoff_replaces_a_stale_socket_file(tmpdir, mocker):
    path = os.path.join(str(tmpdir), watchdog.LISTEN_SOCKET_HANDOFF_NAME)
    with open(path, "w"):
        pass

    server = watchdog.open_listen_socket_handoff(str(tmpdir))
    try:
        assert server is not None
        assert stat.S_ISSOCK(os.stat(path).st_mode)
    finally:
        server.close()


def test_handoff_waits_for_the_state_file_directory(tmpdir):
    state_file_dir = os.path.join(str(tmpdir), "efs")
    assert watchdog.open_listen_socket_handoff(state_file_dir) is None
    watchdog.receive_handed_off_listen_sockets(None)

    # The first mount creates the directory; the next attempt opens the socket.
    os.mkdir(state_file_dir)
    server = watchdog.open_listen_socket_handoff(state_file_dir)
    try:
        assert server is not None
    finally:
        server.close()


def test_handoff_that_cannot_be_bound_is_not_fatal(tmpdir, mocker):
    mocker.patch("socket.socket.bind", side_effect=PermissionError("denied"))

    assert watchdog.open_listen_socket_handoff(str(tmpdir)) is None


def test_held_socket_keeps_the_port_from_every_other_socket(handoff):
    proxy_sock = _listening_proxy_socket()
    port = proxy_sock.getsockname()[1]
    _hand_over(handoff, proxy_sock, _state_file(port))

    # efs-proxy exits.
    proxy_sock.close()

    assert _state_file(port) in watchdog.held_listen_sockets
    for option in (None, socket.SO_REUSEADDR, socket.SO_REUSEPORT):
        assert _bind_fails(port, option)


def test_connections_made_while_the_proxy_is_down_reach_the_restarted_proxy(handoff):
    proxy_sock = _listening_proxy_socket()
    port = proxy_sock.getsockname()[1]
    _hand_over(handoff, proxy_sock, _state_file(port))
    proxy_sock.close()

    # The kernel NFS client reconnects before the proxy is restarted.
    client = socket.create_connection(("127.0.0.1", port), timeout=2)
    try:
        restarted = watchdog.get_listen_socket_for_restart(
            _state_file(port), _state(port)
        )
        restarted.settimeout(2)
        accepted, _ = restarted.accept()
        accepted.close()
    finally:
        client.close()


def test_handoff_from_a_process_not_run_by_root_is_ignored(handoff, mocker):
    mocker.patch("watchdog.get_peer_uid", return_value=1000)
    proxy_sock = _listening_proxy_socket()
    port = proxy_sock.getsockname()[1]
    try:
        _hand_over(handoff, proxy_sock, _state_file(port))
    finally:
        proxy_sock.close()

    assert {} == watchdog.held_listen_sockets
    assert not _bind_fails(port)


@pytest.mark.parametrize(
    "state_file",
    ["../fs-deadbeef.mnt.20000", "~fs-deadbeef.mnt.20000", "not-a-mount", ""],
)
def test_handoff_for_a_name_that_is_not_a_state_file_is_ignored(handoff, state_file):
    proxy_sock = _listening_proxy_socket()
    port = proxy_sock.getsockname()[1]
    try:
        _hand_over(handoff, proxy_sock, state_file)
    finally:
        proxy_sock.close()

    assert {} == watchdog.held_listen_sockets
    assert not _bind_fails(port)


def test_handoff_with_more_than_one_socket_is_ignored_and_closes_them(handoff):
    first = _listening_proxy_socket()
    second = _listening_proxy_socket()
    ports = [first.getsockname()[1], second.getsockname()[1]]
    try:
        _send(
            handoff, _state_file(ports[0]).encode(), [first.fileno(), second.fileno()]
        )
        watchdog.receive_handed_off_listen_sockets(handoff)
    finally:
        first.close()
        second.close()

    assert {} == watchdog.held_listen_sockets
    for port in ports:
        assert not _bind_fails(port)


def _pipe_reader_is_closed_everywhere(write_fd):
    try:
        os.write(write_fd, b"x")
        return False
    except BrokenPipeError:
        return True


def test_handoff_of_an_fd_that_is_not_a_socket_closes_it(handoff):
    read_fd, write_fd = os.pipe()
    try:
        _send(handoff, b"fs-deadbeef.mnt.20000", [read_fd])
        os.close(read_fd)
        watchdog.receive_handed_off_listen_sockets(handoff)

        assert {} == watchdog.held_listen_sockets
        # The watchdog's copy of the read end was closed, not leaked.
        assert _pipe_reader_is_closed_everywhere(write_fd)
    finally:
        os.close(write_fd)


def test_handoff_of_a_socket_and_an_fd_that_is_not_a_socket_closes_both(handoff):
    proxy_sock = _listening_proxy_socket()
    port = proxy_sock.getsockname()[1]
    read_fd, write_fd = os.pipe()
    try:
        _send(handoff, _state_file(port).encode(), [proxy_sock.fileno(), read_fd])
        proxy_sock.close()
        os.close(read_fd)
        watchdog.receive_handed_off_listen_sockets(handoff)

        assert {} == watchdog.held_listen_sockets
        assert not _bind_fails(port)
        assert _pipe_reader_is_closed_everywhere(write_fd)
    finally:
        os.close(write_fd)


def test_handoff_without_a_socket_is_ignored(handoff):
    _send(handoff, b"fs-deadbeef.mnt.20000", [])
    watchdog.receive_handed_off_listen_sockets(handoff)

    assert {} == watchdog.held_listen_sockets


def test_handoff_of_a_socket_not_on_the_loopback_address_is_ignored(handoff):
    other = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    other.bind(("127.0.0.1", 0))
    try:
        _hand_over(handoff, other, _state_file(other.getsockname()[1]))
    finally:
        other.close()

    assert {} == watchdog.held_listen_sockets


def test_received_socket_is_not_inherited_by_processes_the_watchdog_starts(handoff):
    proxy_sock = _listening_proxy_socket()
    port = proxy_sock.getsockname()[1]
    try:
        _hand_over(handoff, proxy_sock, _state_file(port))
    finally:
        proxy_sock.close()

    held = watchdog.held_listen_sockets[_state_file(port)]
    assert not os.get_inheritable(held.sock.fileno())


def test_claim_releases_a_socket_on_another_port(handoff):
    proxy_sock = _listening_proxy_socket()
    port = proxy_sock.getsockname()[1]
    _hand_over(handoff, proxy_sock, _state_file(port))
    proxy_sock.close()

    watchdog.claim_listen_socket(_state_file(port), _state(port + 1))

    assert {} == watchdog.held_listen_sockets
    assert not _bind_fails(port)


def test_claim_keeps_a_socket_on_the_mount_port(handoff):
    proxy_sock = _listening_proxy_socket()
    port = proxy_sock.getsockname()[1]
    _hand_over(handoff, proxy_sock, _state_file(port))
    proxy_sock.close()

    watchdog.claim_listen_socket(_state_file(port), _state(port))

    assert _state_file(port) in watchdog.held_listen_sockets
    assert _state_file(port) in watchdog.claimed_listen_sockets


def test_claim_reads_the_port_from_the_file_name_of_an_older_state_file(handoff):
    proxy_sock = _listening_proxy_socket()
    port = proxy_sock.getsockname()[1]
    _hand_over(handoff, proxy_sock, _state_file(port))
    proxy_sock.close()

    watchdog.claim_listen_socket(_state_file(port), {"cmd": PROXY_CMD})

    assert _state_file(port) in watchdog.held_listen_sockets


def test_socket_of_a_mount_in_progress_is_kept_however_long_the_mount_takes(
    handoff, tmpdir
):
    proxy_sock = _listening_proxy_socket()
    port = proxy_sock.getsockname()[1]
    temp_path = tmpdir.join("~" + _state_file(port))
    temp_path.write("{}")
    _hand_over(handoff, proxy_sock, _state_file(port))
    proxy_sock.close()

    # The mount is still in progress: only the temporary state file exists.
    watchdog.release_listen_sockets_of_removed_mounts(set(), str(tmpdir))
    assert _state_file(port) in watchdog.held_listen_sockets

    # Renamed after `state_files` was listed: the final file is found on disk.
    temp_path.rename(tmpdir.join(_state_file(port)))
    watchdog.release_listen_sockets_of_removed_mounts(set(), str(tmpdir))
    assert _state_file(port) in watchdog.held_listen_sockets


def test_socket_without_a_state_file_is_released(handoff, tmpdir, caplog):
    proxy_sock = _listening_proxy_socket()
    port = proxy_sock.getsockname()[1]
    _hand_over(handoff, proxy_sock, _state_file(port))
    proxy_sock.close()
    caplog.set_level(logging.INFO)

    watchdog.release_listen_sockets_of_removed_mounts(set(), str(tmpdir))

    assert {} == watchdog.held_listen_sockets
    assert not _bind_fails(port)
    assert any("which has no state file" in r.getMessage() for r in caplog.records)


def test_claimed_socket_is_released_with_its_state_file(handoff, tmpdir):
    proxy_sock = _listening_proxy_socket()
    port = proxy_sock.getsockname()[1]
    _hand_over(handoff, proxy_sock, _state_file(port))
    proxy_sock.close()
    watchdog.claim_listen_socket(_state_file(port), _state(port))

    watchdog.release_listen_sockets_of_removed_mounts({_state_file(port)}, str(tmpdir))
    assert _state_file(port) in watchdog.held_listen_sockets

    watchdog.release_listen_sockets_of_removed_mounts(set(), str(tmpdir))
    assert {} == watchdog.held_listen_sockets
    assert set() == watchdog.claimed_listen_sockets
    assert not _bind_fails(port)


def test_restart_without_a_held_socket_binds_and_holds_one():
    probe = socket.socket()
    probe.bind(("127.0.0.1", 0))
    port = probe.getsockname()[1]
    probe.close()

    sock = watchdog.get_listen_socket_for_restart(_state_file(port), _state(port))

    assert ("127.0.0.1", port) == sock.getsockname()
    assert 0 == sock.getsockopt(socket.SOL_SOCKET, socket.SO_REUSEPORT)
    assert sock is watchdog.held_listen_sockets[_state_file(port)].sock
    assert _state_file(port) in watchdog.claimed_listen_sockets


def test_restart_is_refused_when_another_process_holds_the_port():
    squatter = socket.socket()
    squatter.bind(("127.0.0.1", 0))
    port = squatter.getsockname()[1]
    try:
        with pytest.raises(watchdog.TlsPortUnavailableError) as error:
            watchdog.get_listen_socket_for_restart(_state_file(port), _state(port))
    finally:
        squatter.close()
    message = str(error.value)
    assert "port %d is in use by another process" % port in message
    assert "may be going to that process" in message
    assert "Unmount and mount the file system again" in message
    assert {} == watchdog.held_listen_sockets


@pytest.mark.parametrize(
    "cmd",
    [
        ["/usr/bin/stunnel", "/var/run/efs/stunnel-config.fs-deadbeef.mnt.20000"],
        ["nsenter", "--net=/var/run/netns/ns1"] + PROXY_CMD,
        [],
    ],
)
def test_restart_of_a_tunnel_that_cannot_inherit_a_socket_gets_none(cmd):
    assert (
        watchdog.get_listen_socket_for_restart(_state_file(20000), _state(20000, cmd))
        is None
    )
    assert {} == watchdog.held_listen_sockets


NSENTER_PROXY_CMD = ["nsenter", "--net=/proc/5188/ns/net"] + PROXY_CMD


def test_claim_releases_a_socket_handed_over_for_a_proxy_in_another_namespace(
    handoff, caplog
):
    proxy_sock = _listening_proxy_socket()
    port = proxy_sock.getsockname()[1]
    _hand_over(handoff, proxy_sock, _state_file(port))
    proxy_sock.close()

    with caplog.at_level(logging.WARNING):
        watchdog.claim_listen_socket(_state_file(port), _state(port, NSENTER_PROXY_CMD))

    assert {} == watchdog.held_listen_sockets
    assert not _bind_fails(port)
    assert "" == caplog.text


def test_restart_of_a_proxy_in_another_namespace_releases_its_handed_over_socket(
    handoff,
):
    """efs-proxy hands its socket over even when started with nsenter. The proxy the watchdog
    restarts in that namespace binds the port itself, which it cannot while the watchdog
    holds the socket."""
    proxy_sock = _listening_proxy_socket()
    port = proxy_sock.getsockname()[1]
    _hand_over(handoff, proxy_sock, _state_file(port))
    proxy_sock.close()

    sock = watchdog.get_listen_socket_for_restart(
        _state_file(port), _state(port, NSENTER_PROXY_CMD)
    )

    assert sock is None
    assert {} == watchdog.held_listen_sockets
    assert not _bind_fails(port)


def test_restarted_proxy_in_another_namespace_gets_no_listen_fd(mocker, handoff):
    proxy_sock = _listening_proxy_socket()
    port = proxy_sock.getsockname()[1]
    _hand_over(handoff, proxy_sock, _state_file(port))
    proxy_sock.close()
    popen_mock = mocker.patch(
        "watchdog.popen_with_spawn_deadline", return_value=MagicMock(pid=4321)
    )
    mocker.patch("watchdog.is_pid_running", return_value=True)
    mocker.patch(
        "watchdog.update_stunnel_command_for_ecs_amazon_linux_2",
        side_effect=lambda c, *a: c,
    )

    watchdog.start_tls_tunnel(
        [], _state(port, NSENTER_PROXY_CMD), "/tmp", _state_file(port)
    )

    assert NSENTER_PROXY_CMD == popen_mock.call_args[0][0]
    assert {} == watchdog.held_listen_sockets


def test_handoff_from_another_network_namespace_is_ignored(handoff, mocker, tmpdir):
    """efs-proxy started with nsenter hands over a socket from the mount's network namespace.
    Held, it would keep the port bound there, and a proxy the watchdog restarts in that
    namespace could not bind it."""
    other_namespace = tmpdir.join("other-namespace")
    other_namespace.write("")
    ioctl_mock = mocker.patch(
        "watchdog.fcntl.ioctl",
        side_effect=lambda fd, request: os.open(str(other_namespace), os.O_RDONLY),
    )
    proxy_sock = _listening_proxy_socket()
    port = proxy_sock.getsockname()[1]
    _hand_over(handoff, proxy_sock, _state_file(port))
    proxy_sock.close()

    assert watchdog.SIOCGSKNS == ioctl_mock.call_args[0][1]
    assert {} == watchdog.held_listen_sockets
    assert not _bind_fails(port)


# Run in a new user and network namespace: brings up its loopback interface, then hands a socket
# listening on 127.0.0.1 over to the handoff socket at argv[2] for the state file named argv[3].
HAND_OVER_FROM_NEW_NAMESPACE = """
import socket, struct, sys
sock = socket.socket()
sock.bind(("127.0.0.1", 0))
sock.listen(1)
client = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
client.connect(sys.argv[1])
client.sendmsg(
    [sys.argv[2].encode()],
    [(socket.SOL_SOCKET, socket.SCM_RIGHTS, struct.pack("i", sock.fileno()))],
)
"""


def test_handoff_from_a_real_other_network_namespace_is_ignored(handoff):
    """Without mocks: the socket comes from a process in another network namespace, as from
    efs-proxy started with nsenter."""
    unshare = shutil.which("unshare")
    ip = shutil.which("ip") or shutil.which("ip", path="/sbin:/usr/sbin")
    if unshare is None or ip is None:
        pytest.skip("unshare and ip are needed to make a network namespace")
    result = subprocess.run(
        [
            unshare,
            "--user",
            "--map-root-user",
            "--net",
            "sh",
            "-c",
            '"$0" link set lo up && exec "$1" -c "$2" "$3" "$4"',
            ip,
            sys.executable,
            HAND_OVER_FROM_NEW_NAMESPACE,
            handoff.getsockname(),
            "fs-deadbeef.mnt.20049",
        ],
        capture_output=True,
        text=True,
        timeout=30,
    )
    if result.returncode != 0:
        pytest.skip("cannot make a network namespace here: %s" % result.stderr)

    watchdog.receive_handed_off_listen_sockets(handoff)

    assert {} == watchdog.held_listen_sockets


def test_handoff_from_the_watchdog_network_namespace_is_held(handoff, mocker):
    mocker.patch(
        "watchdog.fcntl.ioctl",
        side_effect=lambda fd, request: os.open(
            watchdog.WATCHDOG_NETWORK_NAMESPACE_PATH, os.O_RDONLY
        ),
    )
    proxy_sock = _listening_proxy_socket()
    port = proxy_sock.getsockname()[1]
    _hand_over(handoff, proxy_sock, _state_file(port))
    proxy_sock.close()

    assert _state_file(port) in watchdog.held_listen_sockets
    assert _bind_fails(port)


def test_handoff_is_held_when_the_kernel_cannot_report_the_namespace(handoff, mocker):
    """Before Linux 4.9 the ioctl does not exist. claim_listen_socket then releases a socket
    handed over for a proxy started with nsenter."""
    mocker.patch(
        "watchdog.fcntl.ioctl", side_effect=OSError(errno.ENOTTY, "Inappropriate ioctl")
    )
    proxy_sock = _listening_proxy_socket()
    port = proxy_sock.getsockname()[1]
    _hand_over(handoff, proxy_sock, _state_file(port))
    proxy_sock.close()

    assert _state_file(port) in watchdog.held_listen_sockets


def test_handoff_is_held_when_the_watchdog_namespace_cannot_be_read(handoff, mocker):
    mocker.patch.object(
        watchdog, "WATCHDOG_NETWORK_NAMESPACE_PATH", "/nonexistent/ns/net"
    )
    mocker.patch(
        "watchdog.fcntl.ioctl",
        side_effect=lambda fd, request: os.open("/proc/self/ns/net", os.O_RDONLY),
    )
    proxy_sock = _listening_proxy_socket()
    port = proxy_sock.getsockname()[1]
    _hand_over(handoff, proxy_sock, _state_file(port))
    proxy_sock.close()

    assert _state_file(port) in watchdog.held_listen_sockets


def test_tunnel_listen_port_ignores_a_bad_tls_port():
    state = {"cmd": PROXY_CMD, "tls_port": True}
    assert 20000 == watchdog.get_tunnel_listen_port(_state_file(20000), state)
    assert (
        watchdog.get_tunnel_listen_port("fs-deadbeef.mnt", {"cmd": PROXY_CMD}) is None
    )


def test_popen_tunnel_passes_the_held_socket_and_keeps_it(mocker):
    popen_mock = mocker.patch("watchdog.popen_with_spawn_deadline")
    sock = _listening_proxy_socket()
    try:
        watchdog.popen_tunnel(list(PROXY_CMD), sock)

        args, kwargs = popen_mock.call_args
        assert PROXY_CMD + ["--listen-fd", str(sock.fileno())] == args[0]
        assert (sock.fileno(),) == kwargs["pass_fds"]
        # Still open: the watchdog keeps holding the port.
        assert sock.fileno() != -1
    finally:
        sock.close()


def test_popen_tunnel_without_a_socket_does_not_add_listen_fd(mocker):
    popen_mock = mocker.patch("watchdog.popen_with_spawn_deadline")

    watchdog.popen_tunnel(list(PROXY_CMD), None)

    args, kwargs = popen_mock.call_args
    assert PROXY_CMD == args[0]
    assert () == kwargs["pass_fds"]


def test_restart_tls_tunnel_skips_a_hijacked_port_and_logs_the_error_once(
    mocker, caplog
):
    mocker.patch(
        "watchdog.start_tls_tunnel",
        side_effect=watchdog.TlsPortUnavailableError("held"),
    )
    rewrite_mock = mocker.patch("watchdog.rewrite_state_file")
    state = _state(20000)
    caplog.set_level(logging.DEBUG)

    for _ in range(3):
        watchdog.restart_tls_tunnel([], state, "/tmp", _state_file(20000))

    errors = [r for r in caplog.records if r.levelno == logging.ERROR]
    assert 1 == len(errors)
    assert "Not restarting the TLS tunnel" in errors[0].getMessage()
    assert 2 == sum("Still not restarting" in r.getMessage() for r in caplog.records)
    assert "pid" not in state
    assert state[watchdog.TLS_PORT_UNAVAILABLE_LOGGED] is True
    # The state is rewritten once, to record that the error was logged.
    rewrite_mock.assert_called_once()


def test_restart_tls_tunnel_clears_the_logged_refusal_when_a_restart_succeeds(mocker):
    mocker.patch("watchdog.start_tls_tunnel", return_value=4321)
    rewrite_mock = mocker.patch("watchdog.rewrite_state_file")
    state = _state(20000)
    state[watchdog.TLS_PORT_UNAVAILABLE_LOGGED] = True

    watchdog.restart_tls_tunnel([], state, "/tmp", _state_file(20000))

    assert 4321 == state["pid"]
    assert watchdog.TLS_PORT_UNAVAILABLE_LOGGED not in state
    rewrite_mock.assert_called_once()


def test_restarted_proxy_gets_the_held_socket_and_saved_command_is_unchanged(
    mocker, handoff
):
    proxy_sock = _listening_proxy_socket()
    port = proxy_sock.getsockname()[1]
    _hand_over(handoff, proxy_sock, _state_file(port))
    proxy_sock.close()
    held = watchdog.held_listen_sockets[_state_file(port)].sock
    process = MagicMock(pid=4321)
    popen_mock = mocker.patch(
        "watchdog.popen_with_spawn_deadline", return_value=process
    )
    mocker.patch("watchdog.is_pid_running", return_value=True)
    mocker.patch(
        "watchdog.update_stunnel_command_for_ecs_amazon_linux_2",
        side_effect=lambda c, *a: c,
    )
    state = _state(port)

    pid = watchdog.start_tls_tunnel([], state, "/tmp", _state_file(port))

    assert 4321 == pid
    assert PROXY_CMD + ["--listen-fd", str(held.fileno())] == popen_mock.call_args[0][0]
    assert PROXY_CMD == state["cmd"]


def _write_unmounted_state(state_file_dir, port):
    with open(os.path.join(state_file_dir, _state_file(port)), "w") as f:
        f.write(
            '{"pid": 1, "cmd": %s, "tls_port": %d, "unmount_time": 0}'
            % (str(PROXY_CMD).replace("'", '"'), port)
        )


def test_unmounted_mount_keeps_its_held_socket_until_cleanup(mocker, handoff, tmpdir):
    proxy_sock = _listening_proxy_socket()
    port = proxy_sock.getsockname()[1]
    _hand_over(handoff, proxy_sock, _state_file(port))
    proxy_sock.close()
    state_file_dir = str(tmpdir)
    _write_unmounted_state(state_file_dir, port)
    mocker.patch("watchdog.get_current_local_nfs_mounts", return_value={})
    mocker.patch("watchdog.is_unmount_grace_period_over", return_value=False)
    mocker.patch("watchdog.get_kernel_nfs_client_teardown_max_wait_sec", return_value=0)

    watchdog.check_efs_mounts(MagicMock(), [], 30, 5, state_file_dir)

    # The kernel can still have an NFS client on the port: it stays bound.
    assert _state_file(port) in watchdog.held_listen_sockets
    assert _bind_fails(port)


def test_cleanup_of_an_unmounted_mount_releases_its_held_socket(
    mocker, handoff, tmpdir
):
    proxy_sock = _listening_proxy_socket()
    port = proxy_sock.getsockname()[1]
    _hand_over(handoff, proxy_sock, _state_file(port))
    proxy_sock.close()
    state_file_dir = str(tmpdir)
    _write_unmounted_state(state_file_dir, port)
    mocker.patch("watchdog.is_mount_stunnel_proc_running", return_value=False)

    watchdog.cleanup_mount_state_if_stunnel_not_running(
        1, _state_file(port), state_file_dir, None
    )

    assert {} == watchdog.held_listen_sockets
    assert not _bind_fails(port)


def test_cleanup_waits_for_the_proxy_before_releasing_the_socket(
    mocker, handoff, tmpdir
):
    proxy_sock = _listening_proxy_socket()
    port = proxy_sock.getsockname()[1]
    _hand_over(handoff, proxy_sock, _state_file(port))
    proxy_sock.close()
    state_file_dir = str(tmpdir)
    _write_unmounted_state(state_file_dir, port)
    mocker.patch("watchdog.is_mount_stunnel_proc_running", return_value=True)

    watchdog.cleanup_mount_state_if_stunnel_not_running(
        1, _state_file(port), state_file_dir, None
    )

    assert _state_file(port) in watchdog.held_listen_sockets


def test_loopback_port_of_a_socket_on_another_address_is_none():
    sock = socket.socket()
    try:
        sock.bind(("0.0.0.0", 0))
        assert watchdog.get_loopback_port(sock) is None
    finally:
        sock.close()


def test_loopback_port_of_a_closed_socket_is_none():
    sock = socket.socket()
    sock.close()

    assert watchdog.get_loopback_port(sock) is None


def test_a_second_handoff_for_a_mount_replaces_and_closes_the_first(handoff):
    first = _listening_proxy_socket()
    port = first.getsockname()[1]
    _hand_over(handoff, first, _state_file(port))
    first.close()
    first_held = watchdog.held_listen_sockets[_state_file(port)].sock

    second = socket.socket()
    second.bind(("127.0.0.1", 0))
    try:
        _hand_over(handoff, second, _state_file(port))
    finally:
        second.close()

    assert first_held.fileno() == -1
    # The first socket is closed, so its port is free again.
    assert not _bind_fails(port)


def test_handoff_is_not_opened_on_other_platforms(tmpdir, mocker):
    mocker.patch("sys.platform", "darwin")

    assert watchdog.open_listen_socket_handoff(str(tmpdir)) is None
    assert [] == os.listdir(str(tmpdir))


def test_peer_uid_is_read_from_the_connection():
    left, right = socket.socketpair(socket.AF_UNIX, socket.SOCK_STREAM)
    try:
        assert os.getuid() == watchdog.get_peer_uid(left)
    finally:
        left.close()
        right.close()


def test_an_accept_error_ends_the_poll_without_raising():
    server = MagicMock()
    server.accept.side_effect = OSError("too many open files")

    watchdog.receive_handed_off_listen_sockets(server)

    server.accept.assert_called_once()


def test_a_receive_error_closes_the_connection_and_goes_on(handoff, mocker):
    mocker.patch("watchdog.get_peer_uid", side_effect=OSError("gone"))
    proxy_sock = _listening_proxy_socket()
    port = proxy_sock.getsockname()[1]
    try:
        _send(handoff, _state_file(port).encode(), [proxy_sock.fileno()])
        _send(handoff, _state_file(port).encode(), [proxy_sock.fileno()])
        watchdog.receive_handed_off_listen_sockets(handoff)
    finally:
        proxy_sock.close()

    assert {} == watchdog.held_listen_sockets
    # Both connections were accepted and closed.
    with pytest.raises(BlockingIOError):
        handoff.accept()


def _leave_a_connection_in_time_wait():
    """Return a port with no socket bound, only a connection in TIME_WAIT, the way an
    efs-proxy that exits with a live connection leaves it."""
    listener = _listening_proxy_socket()
    # As efs-proxy does after listen(). Accepted connections take the flag from the listener,
    # and only a connection with it lets a SO_REUSEADDR socket bind past its TIME_WAIT.
    listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    port = listener.getsockname()[1]
    client = socket.create_connection(("127.0.0.1", port), timeout=2)
    accepted, _ = listener.accept()
    # The proxy's side closes first, so its side of the connection goes to TIME_WAIT.
    accepted.close()
    client.recv(1)
    client.close()
    listener.close()
    return port


def test_restart_binds_a_port_left_with_connections_in_time_wait():
    port = _leave_a_connection_in_time_wait()
    # The scenario under test: without SO_REUSEADDR the port cannot be bound.
    assert _bind_fails(port)

    sock = watchdog.get_listen_socket_for_restart(_state_file(port), _state(port))

    assert ("127.0.0.1", port) == sock.getsockname()


def test_restart_socket_listens_at_once_so_no_other_socket_can_share_the_port():
    probe = socket.socket()
    probe.bind(("127.0.0.1", 0))
    port = probe.getsockname()[1]
    probe.close()

    sock = watchdog.get_listen_socket_for_restart(_state_file(port), _state(port))

    assert 1 == sock.getsockopt(socket.SOL_SOCKET, socket.SO_ACCEPTCONN)
    for option in (None, socket.SO_REUSEADDR, socket.SO_REUSEPORT):
        assert _bind_fails(port, option)


def test_restart_is_refused_when_another_socket_shares_the_port_before_listen(mocker):
    mocker.patch(
        "socket.socket.listen", side_effect=OSError(98, "Address already in use")
    )

    with pytest.raises(watchdog.TlsPortUnavailableError):
        watchdog.get_listen_socket_for_restart(_state_file(20000), _state(20000))
    assert {} == watchdog.held_listen_sockets


def test_handoff_retry_failures_are_only_logged_at_debug(tmpdir, mocker, caplog):
    mocker.patch("socket.socket.bind", side_effect=PermissionError("denied"))

    with caplog.at_level(logging.DEBUG):
        assert (
            watchdog.open_listen_socket_handoff(str(tmpdir), log_failure=False) is None
        )

    records = [
        r for r in caplog.records if "Cannot receive listening sockets" in r.message
    ]
    assert [logging.DEBUG] == [r.levelno for r in records]


def test_handoff_first_failure_is_a_warning(tmpdir, mocker, caplog):
    mocker.patch("socket.socket.bind", side_effect=PermissionError("denied"))

    with caplog.at_level(logging.DEBUG):
        assert watchdog.open_listen_socket_handoff(str(tmpdir)) is None

    records = [
        r for r in caplog.records if "Cannot receive listening sockets" in r.message
    ]
    assert [logging.WARNING] == [r.levelno for r in records]


def test_handoff_is_current_while_its_socket_file_exists(handoff):
    assert watchdog.is_listen_socket_handoff_current(handoff)


def test_handoff_whose_socket_file_was_removed_is_opened_again(tmpdir, mocker):
    mocker.patch("watchdog.get_peer_uid", return_value=0)
    path = os.path.join(str(tmpdir), watchdog.LISTEN_SOCKET_HANDOFF_NAME)
    server = watchdog.open_listen_socket_handoff(str(tmpdir))
    # As a cleanup of the state file directory does.
    os.unlink(path)
    assert not watchdog.is_listen_socket_handoff_current(server)

    reopened = watchdog.reopen_listen_socket_handoff_if_needed(server, str(tmpdir))
    try:
        assert reopened is not server
        assert server.fileno() == -1
        assert watchdog.is_listen_socket_handoff_current(reopened)
        # Mount helpers can hand sockets over again.
        proxy_sock = _listening_proxy_socket()
        port = proxy_sock.getsockname()[1]
        _hand_over(reopened, proxy_sock, _state_file(port))
        proxy_sock.close()
        assert _state_file(port) in watchdog.held_listen_sockets
    finally:
        watchdog.close_listen_socket_handoff(reopened)


def test_handoff_whose_socket_file_was_replaced_is_opened_again(tmpdir, mocker):
    path = os.path.join(str(tmpdir), watchdog.LISTEN_SOCKET_HANDOFF_NAME)
    server = watchdog.open_listen_socket_handoff(str(tmpdir))
    os.unlink(path)
    with open(path, "w"):
        pass
    try:
        assert not watchdog.is_listen_socket_handoff_current(server)
    finally:
        watchdog.close_listen_socket_handoff(server)


def test_reopen_keeps_a_current_handoff(handoff, mocker):
    open_mock = mocker.patch("watchdog.open_listen_socket_handoff")

    assert handoff is watchdog.reopen_listen_socket_handoff_if_needed(handoff)
    open_mock.assert_not_called()


def test_reopen_without_a_handoff_tries_to_open_one_quietly(mocker):
    open_mock = mocker.patch("watchdog.open_listen_socket_handoff", return_value=None)

    assert watchdog.reopen_listen_socket_handoff_if_needed(None, "/run/efs") is None
    open_mock.assert_called_once_with("/run/efs", log_failure=False)


def test_handoff_of_a_closed_socket_is_not_current():
    server = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    server.close()

    assert not watchdog.is_listen_socket_handoff_current(server)
