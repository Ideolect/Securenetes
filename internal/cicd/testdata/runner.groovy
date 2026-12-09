// Runs a declarative Jenkinsfile with stand-ins for the Jenkins steps it uses, so a test can see exactly
// which command line each `sh` step receives and what the shell prints. Steps run with real `sh -c`.
import groovy.json.JsonOutput

class Dsl {
  Map env = [BUILD_NUMBER: '42']
  Map secrets = ['registry-token': 's3cr3t-registry', 'deploy-token': 's3cr3t-deploy']
  List calls = []

  def methodMissing(String name, args) {
    args.each { a ->
      if (a instanceof Closure) {
        a.delegate = this
        a.resolveStrategy = Closure.DELEGATE_FIRST
        a()
      }
    }
    null
  }
  def propertyMissing(String name) { env.containsKey(name) ? env[name] : name }
  def propertyMissing(String name, value) { env[name] = value }
  def credentials(String id) { secrets[id] }
  def string(Map m) { m }
  def withCredentials(List bindings, Closure body) {
    bindings.each { env[it.variable] = secrets[it.credentialsId] }
    body.delegate = this
    body.resolveStrategy = Closure.DELEGATE_FIRST
    body()
    bindings.each { env.remove(it.variable) }
  }
  def sh(String cmd) {
    def pb = new ProcessBuilder('sh', '-c', cmd)
    pb.environment().putAll(env.collectEntries { k, v -> [k, v.toString()] })
    pb.redirectErrorStream(true)
    def p = pb.start()
    def out = p.inputStream.text.trim()
    p.waitFor()
    calls << [cmd: cmd.trim(), out: out]
  }
  def sh(Map m) { sh(m.script as String) }
}

def dsl = new Dsl()
def body = new GroovyShell().evaluate('{ -> ' + new File(args[0]).text + '\n}')
body.delegate = dsl
body.resolveStrategy = Closure.DELEGATE_FIRST
body()
println JsonOutput.toJson(dsl.calls)
