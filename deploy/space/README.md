---
title: ACRE Detector
colorFrom: green
colorTo: indigo
sdk: docker
app_port: 7860
pinned: false
short_description: A calibrated IoT intrusion detector, running live
---

# ACRE: catching attacks that try to look normal

A live intrusion detector for IoT network traffic. Three models (LightGBM on flow statistics, a
Transformer on packet order, a GNN on who talks to whom) score every one-minute window of traffic,
and a calibrated rule decides normal, alert or suspected evasion. Five test cases replay real and
adversarial traffic through it.

This Space is deployed automatically from [Ayan-Subhan/ACRE](https://github.com/Ayan-Subhan/ACRE)
on every merge to `main`, after the tests pass. Do not edit it here: changes are overwritten.
