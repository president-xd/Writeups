"""Hand-written thematic phrases -> all 6-word, 26-letter forms -> leet mappings subsets. stdout candidates."""
import itertools, sys

PHRASES = """
the blackwing never explains its rules
the wind remembers what strings forget
strings lie but the blackwing remembers
the blackwing remembers every single byte
trust the math and not the strings
the wind is wrong but math is right
the relay station keeps its secrets
the recorder refuses to explain itself
the validator never explains its criteria
dead relay stations still keep secrets
the strings were never the real answer
ignore the strings and follow the math
the blackwing remembers what you forgot
when the wind turns the wing returns
the abandoned relay still remembers you
reverse the wind to find the wing
a field recorder never forgets a byte
the blackwing judges every single byte
noise in the wind hides the key
the mixer folds the wind into wings
the blackwing only remembers the truth
black wings never explain their reasons
the blackwing turns away from liars
only the right wind wakes the wing
the wind knows what strings never say
promising strings are not always useful
not every promising string is useful
the station fell silent but remembers
silent relays still whisper old secrets
abandoned stations whisper forgotten keys
the field recorder hides the real key
the blackwing accepts only the worthy
the blackwing rejects every false answer
xorshift winds carry the blackwing home
golden ratio winds guide the blackwing
the blackwing flies on xorshift winds
debuggers make the blackwing turn away
ptrace cannot stop the blackwing
the wing remembers every gust of wind
every gust of wind is remembered
the criteria remain hidden in the wind
acceptance criteria hide in the mixer
the validator refuses to explain itself
refusing to explain is still a clue
the blackwing protocol hides in plain sight
hidden in plain sight all along
the answer was never in the strings
the real flag was never a string
look past the strings to the math
the math remembers what words forget
thirty six rounds of wind and wing
six words to wake the blackwing
the blackwing wakes for six words
the black wing remembers the old relay
old relays remember every whisper
whispers on the wind reach the wing
the raven remembers every wrong answer
the crow never forgets a face
blackwing protocol accepts only the truth
the wind is wrong so turn away
turn away when the wind is wrong
the wind was wrong all along
remember the wind and find the wing
find the wing and remember the wind
the blackwing remembers the lost station
the lost station remembers the blackwing
the blackwing still guards the relay
the relay still guards the blackwing
static analysis beats promising strings
dynamic analysis beats promising strings
symbolic execution tames the blackwing
z3 tames the wild blackwing
constraints tame the blackwing protocol
solve the mixer not the strings
the mixer hides the acceptance criteria
the fold hides the acceptance criteria
the wind hides the acceptance criteria
no strings attached to the blackwing
the blackwing has no strings attached
strings attached but never useful
the recorder returned with a secret
the recorder came back with secrets
a recorder from an abandoned relay
the validator speaks only in hashes
hashes speak louder than strings
the blackwing speaks only in hashes
""".strip().splitlines()

FILL = ['the', 'a', 'all', 'its', 'of', 'in', 'to', 'and']
CLS = {'a': '4', 'e': '3', 'i': '1', 'o': '0', 's': '5', 't': '7', 'g': '9', 'b': '8', 'l': '1'}
KEYS = list(CLS)
out = sys.stdout.write
seen = set()


def forms(ws):
    # exact 6 words; also try dropping articles or inserting 'the' to reach 6
    if len(ws) == 6:
        yield ws
    if len(ws) == 7:
        for i in range(7):
            if ws[i] in FILL:
                yield ws[:i] + ws[i + 1:]
    if len(ws) == 5:
        for i in range(6):
            yield ws[:i] + ['the'] + ws[i:]


for p in PHRASES:
    ws = p.split()
    for f in forms(ws):
        if sum(map(len, f)) != 26:
            continue
        s = '_'.join(f)
        present = [k for k in KEYS if k in s]
        # base mapping a,e,i,o always on (author style); optional extra classes s,t,g,b,l
        extra = [k for k in present if k in 'stgbl']
        for r in range(len(extra) + 1):
            for sub in itertools.combinations(extra, r):
                m = {k: CLS[k] for k in 'aeio'}
                for k in sub:
                    m[k] = CLS[k]
                v = s.translate(str.maketrans(m))
                if v not in seen:
                    seen.add(v); out(v + '\n')
        # also plain lowercase (no leet) and only-vowel subsets
        for r in range(1, 4):
            for sub in itertools.combinations('aeio', r):
                v = s.translate(str.maketrans({k: CLS[k] for k in sub}))
                if v not in seen:
                    seen.add(v); out(v + '\n')
sys.stderr.write(f'{len(seen)} candidates\n')
