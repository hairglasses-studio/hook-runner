#!/bin/sh
# Async hook for the "tool.called" / post_tool lifecycle event. Never blocks;
# its exit code and stdout are ignored for non-sync hooks.
echo "tool called: $HOOK_NAME ($HOOK_TOOL_NAME)" >>./hookrunner-example.log
