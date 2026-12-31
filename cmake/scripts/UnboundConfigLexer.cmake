# configlexer.c: config.h/configyyrename.h includes followed by
# flex output for configlexer.lex. Pure CMake replacement for
# the shell printf+flex pipeline unbound's Makefile uses.
# Inputs: -DFLEX=<flex> -DINPUT=<configlexer.lex> -DOUTPUT=<configlexer.c>
execute_process(
    COMMAND "${FLEX}" -t "${INPUT}"
    OUTPUT_VARIABLE _lexer
    RESULT_VARIABLE _result)
if(NOT _result EQUAL 0)
    message(FATAL_ERROR "flex failed on ${INPUT}: ${_result}")
endif()
file(WRITE "${OUTPUT}"
    "#include \"config.h\"\n#include \"util/configyyrename.h\"\n${_lexer}")
