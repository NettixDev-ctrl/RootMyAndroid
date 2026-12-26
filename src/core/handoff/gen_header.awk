BEGIN {
    print "/* generated from core/handoff/handoff.sh; do not edit */"
    print "static const char kHandoffScript[] ="
}
{
    line = $0
    gsub(/\\/, "\\\\", line)
    gsub(/"/, "\\\"", line)
    printf "\"%s\\n\"\n", line
}
END {
    print ";"
}
