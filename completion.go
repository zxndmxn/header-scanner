package main

import (
	"flag"
	"fmt"
	"io"
	"sort"
	"strings"
)

// writeBashCompletion prints a bash completion script built from the live flag set,
// so it cannot drift from the real flags.
func writeBashCompletion(w io.Writer, fs *flag.FlagSet) {
	var names []string
	fs.VisitAll(func(f *flag.Flag) { names = append(names, "--"+f.Name) })
	sort.Strings(names)
	fmt.Fprintf(w, `# bash completion for header-scanner
_header_scanner() {
    local cur prev
    cur="${COMP_WORDS[COMP_CWORD]}"
    prev="${COMP_WORDS[COMP_CWORD-1]}"
    case "$prev" in
        --file|-file|--compare|-compare)
            COMPREPLY=( $(compgen -f -- "$cur") ); return ;;
        --min-grade|-min-grade)
            COMPREPLY=( $(compgen -W "A B C D F" -- "$cur") ); return ;;
        --completion|-completion)
            COMPREPLY=( $(compgen -W "bash" -- "$cur") ); return ;;
        --timeout|-timeout)
            return ;;
    esac
    if [[ "$cur" == -* ]]; then
        COMPREPLY=( $(compgen -W "%s" -- "$cur") )
    fi
}
complete -F _header_scanner header-scanner
`, strings.Join(names, " "))
}
