#!/usr/bin/env python3
"""Render drafts for the installed guarded service without applying them."""

from workeros.managed_drafts import main


if __name__ == '__main__':
    raise SystemExit(main())
