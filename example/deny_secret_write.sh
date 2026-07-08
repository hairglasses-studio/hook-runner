#!/bin/sh
# Sync hook for the "tool.called" / pre_tool lifecycle event. Reads the tool
# payload from $HOOK_TOOL_INPUT (also available as JSON on stdin) and blocks
# by writing a {"decision":"block",...} verdict to stdout.
#
# hooks.yaml's command field is checked for active shell metacharacters
# before it is ever run (see ../hooks.go normalizeHookDef), so control flow
# like this lives in a script rather than inline in the YAML.
case "$HOOK_TOOL_INPUT" in
  *[Ss][Ee][Cc][Rr][Ee][Tt]*)
    echo '{"decision":"block","reason":"refusing to touch a secret-bearing path"}'
    ;;
esac
