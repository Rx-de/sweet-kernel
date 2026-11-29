#!/bin/bash
set -o pipefail
bash miui.sh 2>&1 | grep -v -E 'LLVM ERROR: IO failure on output stream: Broken pipe|warning: storing the address of local variable.*check_top|zip warning: name not matched: .*MIUI-[0-9-]+'
