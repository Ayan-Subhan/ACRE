"""The five test cases shown in the demo: their names and the short explanations in the
three-dot popup. Plain words for a technical audience new to the topic; no em dashes."""

CASES = [
    {"id": 1, "name": "Normal traffic",
     "summary": "Everyday traffic from devices the models never trained on.",
     "info": {"what": "Benign traffic from IoT devices that were held out of training.",
              "how": "Taken straight from the dataset, no changes.",
              "watch": "Alerts here are false alarms, so the false positive rate should stay low."}},
    {"id": 2, "name": "Malicious traffic",
     "summary": "Real attacks, unmodified.",
     "info": {"what": "Scans, password guessing, floods and command-and-control (C2) traffic from "
                      "infected devices.",
              "how": "Captured attack traffic, replayed as recorded.",
              "watch": "Nearly every attack minute should be flagged."}},
    {"id": 3, "name": "Realizable traffic",
     "summary": "The same attacks, slowed 20 times to blend in.",
     "info": {"what": "Attacks reshaped by an attacker who can only change their own packets and "
                      "knows nothing about the detector.",
              "how": "Every attack packet is sent 20 times more slowly (floods 2 times, so they stay "
                     "floods), then the traffic is re-extracted and scored by the real models.",
              "watch": "Slower attacks still get caught."}},
    {"id": 4, "name": "Realizable adversarial traffic",
     "summary": "C2 traffic reshaped with full knowledge of the models.",
     "info": {"what": "Command-and-control traffic edited by an attacker who can see inside all "
                      "three models.",
              "how": "A gradient search over padding, flags, delays and connection splits. The best "
                     "edit it found: a new connection every 16 packets.",
              "watch": "The split fools LightGBM, but the detector still catches it."}},
    {"id": 5, "name": "C2 traffic that evaded",
     "summary": "The same C2 channel, hidden behind ordinary background traffic.",
     "info": {"what": "C2 messages held back while the bot floods, and surrounded by normal-looking "
                      "DNS and time-sync traffic.",
              "how": "40 long-lived cover flows per bot host, about 12,600 harmless packets a device "
                     "would send anyway.",
              "watch": "The detector misses every C2 window."}},
]
