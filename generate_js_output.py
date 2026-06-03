"""
SARIF → JSON 转换脚本，替代 generate_hook.py / generate_if.py / generate_dsc.py
适配 JavaScript CodeQL 查询的输出格式。
"""
import json
import os
import re


def parse_taint_line(line):
    """解析一行 taint path: 'sourceFile:line -> sinkName @ sinkFile:line'"""
    line = line.strip()
    if not line:
        return None
    # 匹配: file:line -> sinkName @ file:line
    m = re.match(r'^(.+?):(\d+)\s+->\s+(\w+)\s+@\s+(.+?):(\d+)$', line)
    if m:
        return {
            "source_file": m.group(1),
            "source_line": int(m.group(2)),
            "sink_name": m.group(3),
            "sink_file": m.group(4),
            "sink_line": int(m.group(5)),
        }
    return None


def extract_from_location_sarif(sarif_path, enter_hook_path, oracle_path):
    """从 location SARIF 生成 enter_hook.json 和 oracle.json"""
    with open(sarif_path, encoding="utf-8") as f:
        data = json.load(f)

    results = data["runs"][0]["results"]
    oracle = {}
    hook_set = set()
    hooks = []

    for r in results:
        msg = r["message"]["text"]
        for line in msg.split("\n"):
            parsed = parse_taint_line(line)
            if not parsed:
                continue

            call_chain = f"{parsed['source_file']}:{parsed['source_line']} -> {parsed['sink_name']}"
            sink_info = {
                "file_path": parsed["sink_file"],
                "sink": parsed["sink_name"],
                "line": parsed["sink_line"],
                "expr": "",
                "caller": os.path.basename(parsed["source_file"])
            }
            if call_chain not in oracle:
                oracle[call_chain] = []
            oracle[call_chain].append(sink_info)

            # enter_hook: 按 source 函数去重
            source_module = os.path.splitext(os.path.basename(parsed["source_file"]))[0]
            hook_key = f"{source_module}:{parsed['source_line']}"
            if hook_key not in hook_set:
                hook_set.add(hook_key)
                hooks.append({
                    "package_name": "*",
                    "module_name": source_module,
                    "func_name": source_module
                })

    with open(enter_hook_path, "w") as f:
        json.dump(hooks, f, indent=2)
    print(f"[+] Written {len(hooks)} hooks to {enter_hook_path}")

    with open(oracle_path, "w") as f:
        json.dump(oracle, f, indent=2)
    print(f"[+] Written {len(oracle)} call chains to {oracle_path}")


def extract_from_if_sarif(sarif_path, output_path):
    """从 if SARIF 生成 *-if.json"""
    with open(sarif_path, encoding="utf-8") as f:
        data = json.load(f)

    results = data["runs"][0]["results"]
    if_conditions = {}

    for r in results:
        msg = r["message"]["text"]
        locs = r.get("locations", [])
        if not locs:
            continue

        loc = locs[0]["physicalLocation"]
        uri = loc["artifactLocation"]["uri"]
        start_line = loc["region"]["startLine"]
        snippet = loc.get("snippet", {}).get("text", "")

        # 提取 sink 名: "If condition on taint path to [sinkName](N)"
        sink_name = ""
        m = re.search(r'to \[(\w+)\]', msg)
        if m:
            sink_name = m.group(1)

        call_chain = f" -> {sink_name}" if sink_name else "unknown"
        module_name = os.path.splitext(os.path.basename(uri))[0]

        if_info = {
            "file_path": uri,
            "module_name": module_name,
            "func_name": module_name,
            "expr": snippet,
            "start_line": start_line
        }
        if call_chain not in if_conditions:
            if_conditions[call_chain] = []
        if_conditions[call_chain].append(if_info)

    with open(output_path, "w") as f:
        json.dump(if_conditions, f, indent=2)
    print(f"[+] Written {sum(len(v) for v in if_conditions.values())} if conditions ({len(if_conditions)} chains) to {output_path}")


def extract_from_dsc_sarif(sarif_path, output_path):
    """从 dsc SARIF 生成 *-dsc.json"""
    with open(sarif_path, encoding="utf-8") as f:
        data = json.load(f)

    results = data["runs"][0]["results"]
    constraints = {}

    for r in results:
        msg = r["message"]["text"]
        # "Taint path: [file:line -> sink @ file:line](N)"
        m = re.search(r'\[(.+?)\]', msg)
        if not m:
            continue
        path_str = m.group(1)
        parsed = parse_taint_line(path_str)
        if not parsed:
            continue

        call_chain = f"{parsed['source_file']}:{parsed['source_line']} -> {parsed['sink_name']}"
        if call_chain not in constraints:
            constraints[call_chain] = []
        constraints[call_chain].append({
            "file_path": parsed["sink_file"],
            "line": parsed["sink_line"]
        })

    with open(output_path, "w") as f:
        json.dump(constraints, f, indent=2)
    print(f"[+] Written {len(constraints)} constraints to {output_path}")


if __name__ == "__main__":
    output_dir = "output/opencode.db"
    sarif_dir = "sarif"
    db_name = "opencode.db"

    os.makedirs(output_dir, exist_ok=True)

    extract_from_location_sarif(
        f"{sarif_dir}/{db_name}-location.sarif",
        f"{output_dir}/enter_hook.json",
        f"{output_dir}/oracle.json"
    )

    extract_from_if_sarif(
        f"{sarif_dir}/{db_name}-if.sarif",
        f"{output_dir}/{db_name}-if.json"
    )

    extract_from_dsc_sarif(
        f"{sarif_dir}/{db_name}-dsc.sarif",
        f"{output_dir}/{db_name}-dsc.json"
    )

    print("\n[✓] All output files generated successfully!")
