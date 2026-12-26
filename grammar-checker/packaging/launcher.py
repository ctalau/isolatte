"""Frozen entry point. The desktop and CLI share one offline checker."""

import sys

if __name__ == "__main__":
    if sys.argv[1:] == ["--desktop"]:
        from checker.desktop import main
    else:
        from checker.__main__ import main

        if "--help" in sys.argv or "-h" in sys.argv:
            print("Run isolatte --desktop to open the offline English editor.\n")
    main()
