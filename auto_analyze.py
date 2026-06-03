import os
import subprocess

DB_HOME = "./"
arg_dbname = "opencode.db"
QUERY_HOME = './ql'
SARIF_HOME = './sarif'
arg_os = None


def analyze_db(query, db, target):
    abdb = os.path.join(DB_HOME, db)
    abquery = os.path.join(QUERY_HOME, query)
    abtarget = os.path.join(SARIF_HOME, target)
    cmd = ["codeql", "database", "analyze", "--rerun", "--format", "sarif-latest", "--sarif-add-snippets", "--max-paths=200", "--output", abtarget, abdb, abquery]
    print(cmd)
    subprocess.run(args=cmd)



db = arg_dbname
filename = arg_dbname
if arg_os:
    filename = filename + "-" + arg_os
ql = "get_if.ql"

if_sarif = filename + "-if.sarif"
location_sarif = filename + "-location.sarif"
dsc_sarif = filename + "-dsc.sarif"
analyze_db("get_if.ql", db, if_sarif)
analyze_db("get_callchain_and_location.ql", db, location_sarif)
analyze_db("get_dataflow_str_constraint.ql", db, dsc_sarif)

run = True

# 使用新的 JS 输出脚本替代旧的 generate_*.py
cmd = ["python", "generate_js_output.py"]
print(cmd)
if run: 
    subprocess.run(cmd)
