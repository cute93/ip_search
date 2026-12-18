import socket


class NetworkDetectionError(RuntimeError):
    pass


def get_local_subnet_range() -> str:
    """현재 컴퓨터가 연결된 네트워크의 /24 대역을 'a.b.c.1-255' 형식으로 반환한다."""
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        s.connect(("8.8.8.8", 80))
        local_ip = s.getsockname()[0]
    except OSError as e:
        raise NetworkDetectionError("네트워크 연결을 감지할 수 없습니다.") from e
    finally:
        s.close()

    if local_ip.startswith("127.") or local_ip.startswith("169.254."):
        raise NetworkDetectionError("유효한 네트워크 인터페이스를 찾을 수 없습니다.")

    prefix = ".".join(local_ip.split(".")[:3])
    return f"{prefix}.1-255"
