import sys
words = """the a an of to in is it and or not no never every all its own my your we you i
blackwing black wing wings protocol protocols remembers remember remembered wind winds wrong turns turn turned away
relay station field recorder abandoned validator validate validated validates validation refuses refused explain explains
acceptance accepted accept accepts criteria strings string promising useful lies lie liar decoy decoys false fake trap traps
hidden truth true real candidate flight flies fly flew raven ravens crow bird birds feather feathers shadow shadows dark darkness
night sky storm silent silence signal signals echo echoes ghost rise rises risen falls fall fallen soar soars soaring
dive hunt hunter cipher key keys xor rotate rotation hash hashes mix mixer mixing state states chaos entropy xorshift golden
nothing reversed reverse reversing engineering engineered cracked crack broken break breaks solved solve decoded decode decrypt
decrypted unlocked unlock mastered master found find recovered recover defeated beaten owned pwned anti debug debugger ptrace
tracer traced trace detected sees see watching watch watches knows know nexus air green eco tas ctf flag input byte bytes
single each one only last first final ends end here now home return returns returned comes came back through beyond above
below over under inside within behind without darkwing feedback chain chained cascade avalanche branch branches path paths
four ways way lane lanes table slot slots mutate mutation mutates collapse collapsed lock locked open opens opened gate
door wakes wake awake sleeps sleep dream dreams forgets forget forgotten silent whisper whispers speaks speak spoke tells
tell told secret secrets code codes message messages transmission transmit transmits stolen steal frequency radio static
noise rain sun moon star stars sea ocean earth forest leaf tree trees eco green clean energy power solar carbon future
planet life alive dead death bones blood iron steel cold warm fire ice frozen burning burn flame flames ash ashes smoke
mirror mirrors glass shatter shattered shards maze lost lose loses lose won win wins victory survived survive survivor
spiral spin spinning twist twisted tangled knot knots unravel unraveled unravels undone undo again still yet always
deep deeper deepest under over where who what why how when then than more less many few none some any every
mind eye eyes sight blind vision sees seen hears heard sound sounds wing wingbeat nest egg talon talons claw claws beak
prey sentinel guardian guard keeper watcher warden gatekeeper oracle prophet herald omen omens sign signs
""".split()
words = sorted(set(words))
maps = [{}, dict(a='4', e='3', i='1', o='0'), dict(a='4', e='3', i='1', o='0', t='7'),
        dict(a='4', e='3', i='1', o='0', s='5'), dict(a='4', e='3', i='1', o='0', s='5', t='7'),
        dict(e='3'), dict(e='3', o='0'), dict(a='4', e='3'), dict(i='1', o='0'), dict(e='3', i='1', o='0'),
        dict(a='4', i='1'), dict(a='4', e='3', i='1')]
mode = sys.argv[1] if len(sys.argv) > 1 else 'all'
toks = set()
for w in words:
    use = maps if mode == 'all' else maps[:1]
    for m in use:
        toks.add(''.join(m.get(c, c) for c in w))
toks = sorted(toks)
open(sys.argv[2] if len(sys.argv) > 2 else 'toks.txt', 'w').write('\n'.join(toks) + '\n')
# leaf count estimate
from collections import Counter
cnt = Counter(len(t) for t in toks)
maxd = int(sys.argv[3]) if len(sys.argv) > 3 else 6
# ways[d][L] = sequences of d tokens, total length incl separators
ways = {0: {0: 1}}
total = 0
for d in range(1, maxd + 1):
    nw = Counter()
    for L, c in ways[d - 1].items():
        for tl, tc in cnt.items():
            nl = L + tl + (1 if d > 1 else 0)
            if nl <= 31:
                nw[nl] += c * tc
    ways[d] = nw
    total += nw.get(31, 0)
    print(d, nw.get(31, 0), file=sys.stderr)
print(len(toks), 'tokens, leaves', total, file=sys.stderr)
