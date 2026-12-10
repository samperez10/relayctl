"""Shared fixtures for the unit tests."""
from __future__ import annotations

import base64
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT / "src") not in sys.path:
    sys.path.insert(0, str(ROOT / "src"))

from relayd.nodes import Registry, make_node  # noqa: E402

UUID = "711c018e-2692-4aa8-93f3-544d83fcd16c"
PBK = "HyVSZ2OyySwXT-xRhTAqoiuYflIaj_b0Jxm7S1Iq9hs"
SID = "7a76f3c4b9dd"


def reality_uri(server="152.53.127.196", *, uuid=UUID, sni="www.cloudflare.com", port=443):
    return (
        f"vless://{uuid}@{server}:{port}?encryption=none&flow=xtls-rprx-vision"
        f"&security=reality&sni={sni}&fp=chrome&pbk={PBK}&sid={SID}&type=tcp"
        f"#Reality_{server}"
    )


def xhttp_uri(server="152.53.127.196"):
    return (
        f"vless://{UUID}@{server}:8443?encryption=none&security=tls&type=xhttp"
        "&sni=example.com&alpn=h2&mode=stream-up&path=%2Forbit%2Fabc"
    )


def ss_uri(server="108.181.124.226", *, method="chacha20-ietf-poly1305", password="6daLqV3AjUb3"):
    token = base64.urlsafe_b64encode(f"{method}:{password}".encode()).decode().rstrip("=")
    return f"ss://{token}@{server}:443#Amsterdam_II"


def ss_legacy_uri(server="198.51.100.7", *, method="aes-256-gcm", password="secret"):
    blob = base64.b64encode(f"{method}:{password}@{server}:8388".encode()).decode()
    return f"ss://{blob}#Legacy"


def vmess_uri(
    server="support.zoom.us",
    *,
    uuid="787084c0-17a9-4884-936d-a8bf2afe771b",
    host="vpn.example.com",
):
    payload = {
        "v": "2",
        "ps": "CREEB",
        "add": server,
        "port": "443",
        "id": uuid,
        "aid": "0",
        "scy": "auto",
        "net": "ws",
        "type": "none",
        "host": host,
        "path": "/",
        "tls": "tls",
        "sni": host,
        "alpn": "",
    }
    blob = base64.b64encode(json.dumps(payload).encode()).decode()
    return f"vmess://{blob}"


def hysteria2_uri(server="198.51.100.9", *, password="hunter2"):
    return f"hysteria2://{password}@{server}:443?sni=edge.example.com&insecure=1#Hy2"


def registry(tmp_path, *uris, tiers=None):
    store = Registry(Path(tmp_path) / "nodes.json")
    store.load()
    tiers = tiers or {}
    for index, uri in enumerate(uris):
        store.add_uri(uri, tier=tiers.get(index, "premium"), source="test")
    store.save()
    return store


def panel_payload(servers=("152.53.127.196", "159.195.16.143")):
    return {
        "counts": {"total": len(servers) * 2},
        "vless_reality": [
            {
                "zone": "premium_de",
                "country": "Germany",
                "protocol": "vless",
                "server": server,
                "port": 443,
                "uuid": UUID,
                "sni": "www.cloudflare.com",
                "public_key": PBK,
                "short_id": SID,
                "transport": "tcp",
                "uri": reality_uri(server),
            }
            for server in servers
        ],
        "vless_xhttp": [
            {
                "zone": "free_other_de",
                "protocol": "vless",
                "server": server,
                "port": 8443,
                "uuid": UUID,
                "uri": xhttp_uri(server),
            }
            for server in servers
        ],
        "vmess": [{"ps": "CREEB", "protocol": "vmess", "uri": vmess_uri()}],
    }
