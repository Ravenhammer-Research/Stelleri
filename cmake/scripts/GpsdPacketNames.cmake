# packet_names.h from packet_states.h: lines of the form
# "    NAME," become "   \"NAME\",". Pure CMake replacement for
# the sed transform gpsd's SConscript uses.
# Inputs: -DINPUT=<packet_states.h> -DOUTPUT=<packet_names.h>
file(READ "${INPUT}" _content)
string(REGEX REPLACE "\n *([A-Z][A-Z0-9_]*)," "\n   \"\\1\"," _content "${_content}")
file(WRITE "${OUTPUT}" "${_content}")
