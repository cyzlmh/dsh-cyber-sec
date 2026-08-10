/** Default assessment/redteam skill exposure seam; no LLM, Docker, or credentials. */

import assert from 'node:assert/strict'
import { apply } from '../plugins/cyber-skills/index.ts'

function registered(profile: 'assessment' | 'redteam'): string[] {
  const names: string[] = []
  const ctx = { skills: { register: (skill: { name: string }) => names.push(skill.name) } }
  apply(ctx as never, { profile })
  return names.sort()
}

const assessment = registered('assessment')
const redteam = registered('redteam')
assert.equal(assessment.length, 8)
assert.equal(redteam.length, 21)
for (const name of assessment) assert.ok(redteam.includes(name), `${name} missing from redteam profile`)
assert.ok(redteam.includes('post-exploitation'))
assert.ok(!assessment.includes('post-exploitation'))

console.log(`skills seam probe passed: assessment=${assessment.length}, redteam=${redteam.length}`)
