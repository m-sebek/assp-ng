# SPDX-License-Identifier: GPL-3.0-or-later
"""The load test writes a default.toml that turns the network checks off (spec 2a, 7).

The script is not run here; its here-document is extracted and loaded like a real policy file.
"""
import re
from pathlib import Path

from asspng.config.loader import load_config
from asspng.config.policy import PolicyResolver
from asspng.smtp.address import parse_path

SCRIPT = Path(__file__).parents[2] / "load" / "run_load.sh"
OFF = ("dnsbl", "rwl", "spf", "dkim", "dmarc", "sender_domain", "ptr", "greylist",
       "same_subject", "local_spoof")


def test_load_script_default_toml_turns_the_network_checks_off(etc_dir: Path) -> None:
    match = re.search(r'cat >"\$work/etc/default\.toml" <<TOML\n(.*?)\nTOML\n',
                      SCRIPT.read_text(encoding="utf-8"), re.S)
    assert match, "run_load.sh must write default.toml with a here-document"
    (etc_dir / "default.toml").write_text(match.group(1) + "\n", encoding="utf-8")
    address = parse_path("<user@example.com>")
    assert address is not None
    policy = PolicyResolver(load_config(etc_dir)).for_recipient(address)
    for name in OFF:
        assert policy.values[f"checks.{name}.mode"] == "off", name
        assert policy.sources[f"checks.{name}.mode"] == "default", name
