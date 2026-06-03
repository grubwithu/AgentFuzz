import javascript
import util.util

// 定义所有危险 Sink
predicate is_sink(DataFlow::CallNode cn, string name) {
  name = cn.getCalleeName() and
  name in ["eval", "exec", "execSync", "spawn", "spawnSync",
           "system", "writeFile", "writeFileSync", "query", "execute"]
}

// 污点追踪配置：从函数参数到危险 Sink
class AgentFuzzConfig extends TaintTracking::Configuration {
  AgentFuzzConfig() { this = "AgentFuzzConfig" }

  override predicate isSource(DataFlow::Node source) {
    source instanceof DataFlow::ParameterNode
    or
    source instanceof RemoteFlowSource
  }

  override predicate isSink(DataFlow::Node sink) {
    is_sink(_, _) and
    sink = any(DataFlow::CallNode cn | is_sink(cn, _)).getAnArgument()
  }
}

// Source 类：封装一条从输入到 Sink 的完整污点路径
class Source extends DataFlow::Node {
  DataFlow::CallNode sink;
  string sinkName;
  DataFlow::Node source;
  AgentFuzzConfig cfg;

  Source() {
    cfg = any(AgentFuzzConfig c) and
    cfg.hasFlow(source, this) and
    is_sink(sink, sinkName) and
    this = sink.getAnArgument()
  }

  DataFlow::CallNode getSink() { result = sink }
  string getSinkName() { result = sinkName }
  DataFlow::Node getSource() { result = source }

  // 格式: sourceFunc@sourceFile -> sinkName@sinkFile$$line:col$$line:col
  string getPathStr() {
    result = source.getEnclosingCallable().getName() + "@" +
             source.getLocation().getFile().getBaseName() + " -> " +
             sinkName + "@" +
             sink.getLocation().getFile().getAbsolutePath() + "$$" +
             sink.getLocation().getStartLine().toString() + ":" +
             sink.getLocation().getStartColumn().toString() + "$$" +
             sink.getLocation().getEndLine().toString() + ":" +
             sink.getLocation().getEndColumn().toString()
  }

  // 供 get_if.ql 使用
  string getCallerName() {
    result = source.getEnclosingCallable().getName()
  }
}
