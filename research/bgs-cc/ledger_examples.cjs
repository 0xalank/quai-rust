// Offline, disposable examples. Requires the local SDK dependencies, cast and
// the vault build artifact. The factory, registry and algorithm ID are mocks.
const {keccak_256} = require('../../sdk/node_modules/@noble/hashes/sha3.js')
const {readFileSync} = require('node:fs')
const {execFileSync} = require('node:child_process')
const assert = require('node:assert/strict')
const k = (...parts) => Buffer.from(keccak_256(Buffer.concat(parts)))
const num = (n, size) => Buffer.from(n.toString(16).padStart(2*size, '0'), 'hex')
const hex = b => '0x'+b.toString('hex')
const bytes = x => Buffer.from(x.slice(2), 'hex')
const cast = (...a) => execFileSync('cast', a, {encoding:'utf8'}).trim()
const code = bytes(require('../../contracts/quantum-vault/out/HybridQuantumVault.sol/HybridQuantumVault.json').bytecode.object)
const rows = readFileSync(process.argv[2],'utf8').trim().split('\n').map(JSON.parse)
const fixture = name => rows.find(x => x.name === name)
function find(calc, ledger) {
    for (let i = 0; i < 1000000; i++) {
        const preimage = calc(i), address = k(preimage).subarray(12)
        if (address[0] === 0 && address[1]>>7 === ledger) {
            assert.equal(hex(k(preimage)), cast('keccak',hex(preimage)))
            return {nonce:i, address:hex(address)}
        }
    }
    throw Error('no matching address')
}
const factory = num(0xfa,20), registry = num(0xab,20)
const quaiKey = fixture('compact19')
const args = cast('abi-encode','f(address,address,uint8,bytes,uint8,bool,bytes32,uint64)',
    hex(registry),hex(num(0,20)),'240','0x'+quaiKey.pk,'1','false',hex(num(0,32)),'0')
const init = k(code,bytes(args))
const vault = find(i => Buffer.concat([num(255,1),factory,num(i,32),init]),0)
const domain = k(Buffer.from('QUAI_HYBRID_QUANTUM_VAULT_EXEC_V1'))
const dataHash = k(Buffer.alloc(0))
function account(chain, destination, value, nonce) {
    const body = Buffer.concat([domain,num(chain,32),num(0,12),bytes(vault.address),
        num(destination,32),num(value,32),dataHash,num(nonce,32)])
    assert.equal(hex(body),cast('abi-encode','f(bytes32,uint256,address,address,uint256,bytes32,uint256)',
        hex(domain),String(chain),vault.address,hex(num(destination,20)),String(value),hex(dataHash),String(nonce)))
    return k(body).toString('hex')
}
const qiKey = fixture('compact18')
const qi = find(i => Buffer.concat([Buffer.from(qiKey.pk,'hex'),num(i,4)]),1)
function cash(chain, zone, index, nonce, denom) {
    const body = Buffer.concat([Buffer.from('quai-qi-pq-tx-v1'),num(chain,8),num(0,1),num(zone,1),
        num(1,4),k(Buffer.from('test-outpoint')),num(index,2),bytes(qi.address),num(nonce,4),
        num(1,4),num(denom,1),Buffer.from('0080'+'11'.repeat(18),'hex')])
    assert.equal(hex(k(body)),cast('keccak',hex(body)))
    return k(body).toString('hex')
}
const n=qi.nonce
console.log(JSON.stringify([
    {name:quaiKey.name, route:vault, digest:account(9001,1000,7,0),
        other:[account(9002,1000,7,0),account(9001,1001,7,0),account(9001,1000,8,0),account(9001,1000,7,1)]},
    {name:qiKey.name, route:qi, digest:cash(9001,0,0,n,0),
        other:[cash(9002,0,0,n,0),cash(9001,1,0,n,0),cash(9001,0,1,n,0),cash(9001,0,0,n+1,0),cash(9001,0,0,n,1)]}
],null,2))
