"""Platform-specific raw socket access.

* Linux   : ``AF_PACKET`` / ``SOCK_RAW`` - frames include the Ethernet header.
* Windows : ``AF_INET`` / ``SOCK_RAW`` + ``SIO_RCVALL`` - frames start at the IPv4 header.
"""

from __future__ import annotations

import socket
import sys
from typing import Optional

ETH_P_ALL = 0x0003
PACKET_OUTGOING = 4
_RCVBUF = 4 * 1024 * 1024
_FRAME_BUFFER = 65536


class CaptureError(RuntimeError):
    """Base class for capture setup/runtime failures."""


class CapturePermissionError(CaptureError):
    """Raised when the process lacks the privileges needed for a raw socket."""


class UnsupportedPlatformError(CaptureError):
    """Raised on platforms without raw-socket sniffing support."""


class RawCapture:
    """Context manager around a raw socket.

    :meth:`read` returns a ``memoryview`` over an internal buffer that is **reused** on the
    next call - parse or copy it before reading again. It returns ``None`` on timeout so the
    caller can check stop flags and timers.
    """

    def __init__(self, interface: Optional[str] = None, timeout: float = 1.0) -> None:
        self._interface = interface
        self._timeout = timeout
        self._sock: Optional[socket.socket] = None
        self._buf = bytearray(_FRAME_BUFFER)
        self._view = memoryview(self._buf)
        self._is_linux = sys.platform.startswith("linux")
        self._is_windows = sys.platform == "win32"
        self.link_layer = self._is_linux

    # -- lifecycle ------------------------------------------------------------------
    def open(self) -> "RawCapture":
        try:
            if self._is_linux:
                self._open_linux()
            elif self._is_windows:
                self._open_windows()
            else:
                raise UnsupportedPlatformError(
                    f"Raw-socket sniffing is supported on Linux and Windows, not {sys.platform!r}."
                )
        except PermissionError as exc:
            self.close()
            raise CapturePermissionError(
                "Raw sockets need elevated privileges (root / CAP_NET_RAW on Linux, "
                "Administrator on Windows)."
            ) from exc
        except OSError as exc:
            self.close()
            raise CaptureError(f"Could not open raw socket: {exc}") from exc
        return self

    def _open_linux(self) -> None:
        sock = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(ETH_P_ALL))
        self._sock = sock
        if self._interface:
            sock.bind((self._interface, 0))
        self._tune(sock)

    def _open_windows(self) -> None:
        host = self._interface or socket.gethostbyname(socket.gethostname())
        sock = socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_IP)
        self._sock = sock
        sock.bind((host, 0))
        sock.setsockopt(socket.IPPROTO_IP, socket.IP_HDRINCL, 1)
        sock.ioctl(socket.SIO_RCVALL, socket.RCVALL_ON)  # type: ignore[attr-defined]
        self._tune(sock)

    def _tune(self, sock: socket.socket) -> None:
        sock.settimeout(self._timeout)
        try:
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, _RCVBUF)
        except OSError:
            pass  # best effort

    def close(self) -> None:
        sock, self._sock = self._sock, None
        if sock is None:
            return
        try:
            if self._is_windows:
                sock.ioctl(socket.SIO_RCVALL, socket.RCVALL_OFF)  # type: ignore[attr-defined]
        except OSError:
            pass
        sock.close()

    def __enter__(self) -> "RawCapture":
        return self.open()

    def __exit__(self, *exc: object) -> None:
        self.close()

    # -- reading --------------------------------------------------------------------
    def read(self) -> Optional[memoryview]:
        sock = self._sock
        if sock is None:
            raise CaptureError("Capture is not open.")
        while True:
            try:
                nbytes, addr = sock.recvfrom_into(self._buf)
            except TimeoutError:
                return None
            except OSError as exc:
                raise CaptureError(f"Receive failed: {exc}") from exc
            # Loopback frames are delivered twice (outgoing + incoming); keep one copy.
            if self._is_linux and addr[2] == PACKET_OUTGOING and addr[0] == "lo":
                continue
            return self._view[:nbytes]
