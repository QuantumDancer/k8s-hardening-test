# Condense a Claude Code session log into one line per event, for a retrospective: user prompts,
# tool calls abbreviated, tool errors flagged.
#
#   jq -r -f scripts/retro-digest.jq ~/.claude/projects/<project>/<session>.jsonl
#   jq -r -f scripts/retro-digest.jq ~/.claude/projects/<project>/<session>/subagents/*.jsonl
#
# The main log of an orchestrating session runs to megabytes, and most of its user turns are text
# the harness injects: skill bodies, system reminders, task notifications and subagent hand-backs.
# Those collapse to one short line each (a hand-back keeps its opening, where the outcome is), so
# the digest of a whole increment fits a few reads.
def trunc(n): if length > n then .[0:n] + "…" else . end;
def oneline: gsub("\n"; " ⏎ ");

# A user turn's text, classified by what injected it.
def user_line:
  if startswith("Base directory for this skill") then empty
  elif test("^\\s*<system-reminder>") then empty
  elif test("^<local-command-caveat>") then empty
  elif test("^<task-notification>") then
    "  NOTE: " + ((capture("<summary>(?<s>[^<]*)</summary>").s) // "task notification" | trunc(200))
  # A hand-back opens with the harness's fixed notice, one unindented paragraph ending "The report
  # follows:"; the harness indents every line of the report by two spaces. Cutting up to the first
  # indented line leaves the report's opening, where the outcome is.
  elif test("<agent-message from=") then
    "  HANDBACK " + ((capture("<agent-message from=\"(?<a>[^\"]*)\"").a) // "?") + ": "
      + (sub("(?s)^.*?\\n  "; "") | oneline | trunc(500))
  elif startswith("This session is being continued") then "  COMPACTED"
  else "USER: " + (oneline | trunc(1500)) end;

if .type == "user" then
  if (.message.content | type) == "string" then
    .message.content | user_line
  else
    (.message.content[]? |
      if .type == "tool_result" and (.is_error == true) then
        "  !ERR: " + ((.content | if type == "array" then map(.text? // "") | join(" ") else tostring end) | oneline | trunc(400))
      elif .type == "text" then .text | user_line
      else empty end)
  end
elif .type == "assistant" then
  (.message.content[]? |
    if .type == "tool_use" then
      "  TOOL " + .name + ": " + ((.input.command // .input.file_path // .input.description // .input.skill // .input.prompt // (.input | tostring)) | tostring | oneline | trunc(250))
    elif .type == "text" then "ASSIST: " + (.text | oneline | trunc(600))
    else empty end)
else empty end
