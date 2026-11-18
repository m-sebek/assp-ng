# SPDX-License-Identifier: GPL-3.0-or-later
from pathlib import Path


def test_new_dependencies_come_from_debian() -> None:
    import authres
    import dkim
    import regex
    import spf

    for module in (authres, dkim, regex, spf):
        assert module.__file__.startswith("/usr/lib/python3/dist-packages/")
    assert Path("/usr/share/publicsuffix/public_suffix_list.dat").is_file()
