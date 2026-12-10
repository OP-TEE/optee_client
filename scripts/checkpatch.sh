#!/bin/bash
# SPDX-License-Identifier: BSD-2-Clause

if [ -z "$OPTEE_OS_PATH" ]; then
   OPTEE_OS_PATH="../optee_os";
fi

source "$OPTEE_OS_PATH/scripts/checkpatch.sh" "$@"
