"""Packet-space (realizable) attacks on the Gotham ladder.

* ``gotham_packets`` - the attacker's packet edits (pad, slow, split, flags) and their rules.
* ``gotham_twin``    - a differentiable copy of the extractor, for tier 2.
* ``gotham_pgd``     - the tier 2 loss and PGD loop.
* ``gotham_realize`` - tier 1: the ART edits realized as packets.
"""
