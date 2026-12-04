from __future__ import annotations

import os
import socket
import sys


def main() -> None:
    if sys.argv[1:] == ["doctor"]:
        from .doctor import run

        raise SystemExit(run())
    if sys.argv[1:2] == ["status"]:
        from .status_cmd import run

        raise SystemExit(run(sys.argv[2:]))
    if sys.argv[1:2] == ["backup-check"]:
        from .backup_check import run

        raise SystemExit(run(sys.argv[2:]))
    if sys.argv[1:2] == ["rotate-key"]:
        from .key_rotate import run

        raise SystemExit(run(sys.argv[2:]))
    if sys.argv[1:]:
        raise SystemExit(
            "用法: python -m cred_broker "
            "[doctor | status [--json] | backup-check --db PATH --key PATH | "
            "rotate-key --db PATH --old-key PATH --new-key PATH [--dry-run] [--generate-new-key]]"
        )
    import uvicorn

    from .app import create_app
    from .config import load_config

    cfg = load_config()
    host, _, port = cfg.binding.rpartition(":")
    app = create_app(cfg)

    # 服务应由非 root 专用账号运行（systemd User=broker / 容器 UID 10001）；此处绑定配置的 IPv4 地址
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    sock.bind((host or "127.0.0.1", int(port)))
    sock.listen(128)
    sock.set_inheritable(True)

    config = uvicorn.Config(app, log_level=os.environ.get("CB_LOG_LEVEL", "info"),
                            access_log=False, proxy_headers=False, forwarded_allow_ips="")
    server = uvicorn.Server(config)
    server.run(sockets=[sock])


if __name__ == "__main__":
    main()
