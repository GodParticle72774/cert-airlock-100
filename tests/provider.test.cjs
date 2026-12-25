const assert = require('node:assert/strict')
const test = require('node:test')
const fs = require('node:fs')
const vm = require('node:vm')
const path = require('node:path')

test('cert-airlock-100 VS Code provider registers and disposes local MCP server command', () => {
  const root = path.resolve(__dirname, '..')
  const manifest = require(path.join(root, 'vscode/package.json'))
  const spec = require(path.join(root, 'server.json'))
  const entry = manifest.contributes.mcpServerDefinitionProviders[0]
  assert.equal(manifest.publisher, 'GodParticle')
  assert.equal(entry.id, 'cert-airlock-100')
  let registered
  const disposable = { dispose() { registered = undefined } }
  const api = {
    McpStdioServerDefinition: class {
      constructor(label, command) { Object.assign(this, { label, command }) }
    },
    lm: {
      registerMcpServerDefinitionProvider(id, provider) {
        assert.equal(id, entry.id)
        registered = provider
        return disposable
      }
    }
  }
  const module = { exports: {} }
  vm.runInNewContext(
    fs.readFileSync(path.join(root, 'vscode/provider.js'), 'utf8'),
    { module, require: name => name === 'vscode' ? api : manifest }
  )
  const context = { subscriptions: [] }
  module.exports.activate(context)
  const [definition] = registered.provideMcpServerDefinitions()
  assert.equal(definition.command, spec.packages[0].identifier)
  assert.equal(definition.label, entry.label)
  context.subscriptions[0].dispose()
  assert.equal(registered, undefined)
})
