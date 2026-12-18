"""Plan difok configuration without weakening an existing positive requirement."""
import base64
import re

from ansible.errors import AnsibleFilterError

ASSIGNMENT = re.compile(r"^[ \t]*difok[ \t]*=", re.IGNORECASE)
VALUE = re.compile(r"^[ \t]*difok[ \t]*=[ \t]*([+]?[0-9]+)[ \t]*(?:#.*)?$", re.IGNORECASE)
MAIN = "/etc/security/pwquality.conf"


def difok_plan(results, requested, preserve_stronger=True):
    """Positive values are floors unless explicitly configured as exact policy."""
    if isinstance(requested, bool) or not isinstance(requested, (int, str)):
        raise AnsibleFilterError("ubtu24stig_pass_difok must be a integer or decimal string")
    text = str(requested).strip()
    if not re.fullmatch(r"[+-]?[0-9]+", text) or not -2147483647 <= int(text) <= 2147483646:
        raise AnsibleFilterError("ubtu24stig_pass_difok must be between -2147483647 and 2147483646")
    value = int(text)
    files = {}
    identities = {}
    requirements = [value]
    for result in results:
        item = result["item"]
        identity = (item["dev"], item["inode"])
        previous = identities.get(identity)
        if previous:
            if item["path"] != MAIN:
                continue
            del files[previous]
        identities[identity] = item["path"]
        content = base64.b64decode(result["content"]).decode("utf-8")
        files[item["path"]] = {"content": content, "mode": item["mode"]}
        for line in content.splitlines():
            match = VALUE.fullmatch(line)
            if match and int(match[1]) <= 2147483646:
                requirements.append(int(match[1]))
    if value > 0 and preserve_stronger:
        value = max(requirements)
    files.setdefault(MAIN, {"content": "", "mode": "0644"})
    plan = []
    for path, current in sorted(files.items()):
        content = "".join(line for line in current["content"].splitlines(keepends=True)
                          if not ASSIGNMENT.match(line))
        if path == MAIN:
            if content and not content.endswith("\n"):
                content += "\n"
            content += f"difok = {value}\n"
        plan.append({"path": path, "content": content, "mode": current["mode"]})
    return plan


class FilterModule:
    """Expose the focused policy planner to the role."""

    def filters(self):
        return {"ubtu24stig_difok_plan": difok_plan}
