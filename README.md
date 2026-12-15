# Firewall Simulator

[![Tests](https://github.com/Json8913/firewall-simulator/actions/workflows/checks.yml/badge.svg?branch=main)](https://github.com/Json8913/firewall-simulator/actions/workflows/checks.yml)

This Python simulator checks sample traffic against an ordered list of firewall rules. The first matching rule wins, and unmatched traffic is denied.

## Run it

```sh
python3 firewall_simulator.py
```

Run `python3 gui.py` to view the rules and decisions in Tkinter.

## Example

![Decisions for sample traffic](screenshots/firewall-simulator-demo.png)

The sample allows HTTPS from the trusted subnet. Each decision shows the matched rule or the default action.

## What I'd improve

Load rules from a JSON file and point to the fields that fail validation.
