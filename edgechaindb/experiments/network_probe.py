"""Probe network-layer loss inside a disposable worker namespace."""
import argparse
import json
import platform
from .worker import _configure_packet_loss, _drop_netem_setup_privileges

def main():
    parser=argparse.ArgumentParser()
    parser.add_argument("backend",choices=("netem","iptables"))
    parser.add_argument("percent",type=float)
    a=parser.parse_args()
    try:
        mode,evidence=_configure_packet_loss(a.percent,a.backend)
    finally:
        _drop_netem_setup_privileges()
    print(json.dumps({"status":"PASS","backend":mode,"configured_percent":a.percent,
                      "readback":evidence,"kernel":platform.release()}),flush=True)

if __name__=="__main__":
    main()
