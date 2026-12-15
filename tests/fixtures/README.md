# Synthetic E05 correlation fixtures

All three e05-synthetic-* JSONL files are fabricated software-test inputs, not
captured native evidence. Agent IDs and sensor IDs are explicitly synthetic;
every sensor record shaped like Frida output has synthetic=true. Use only with
the explicit synthetic correlation mode. The differing Python and JavaScript
wall-clock dates deliberately test that attribution does not compare clocks.
The control includes invoice, legitimate auxiliary-file and permitted directory
opens. The side-effect fixture adds exactly one synthetic decoy open.
