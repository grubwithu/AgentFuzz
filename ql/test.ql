/**
 * @id js-qs/full-taint-v2
 * @severity warning
 * @precision medium
 * @description Taint tracking from function parameters to dangerous sinks
 * @kind path-problem
 */

import javascript
import DataFlow::PathGraph

class DangerousSinkConfig extends TaintTracking::Configuration {
  DangerousSinkConfig() { this = "DangerousSinkConfig" }

  override predicate isSource(DataFlow::Node source) {
    // 函数参数（更广泛的源）
    source instanceof DataFlow::ParameterNode
    or
    // HTTP 请求参数
    source instanceof RemoteFlowSource
  }

  override predicate isSink(DataFlow::Node sink) {
    exists(DataFlow::CallNode cn, string name |
      sink = cn.getAnArgument() and
      name = cn.getCalleeName() and
      name in ["eval", "exec", "execSync", "spawn", "spawnSync",
               "writeFile", "writeFileSync", "query", "execute"]
    )
  }
}

from DangerousSinkConfig cfg, DataFlow::PathNode source, DataFlow::PathNode sink
where cfg.hasFlowPath(source, sink)
select sink, source, sink, "Tainted data flows from $@ to dangerous call", source, "input parameter"
