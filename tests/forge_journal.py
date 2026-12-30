#!/usr/bin/env python3
"""The reservation journal of forgeguard in separate processes that contend for it and die
inside its writes.

    python3 tests/forge_journal.py PATH/TO/guardcheck [--case NAME]...

guardcheck (pkg/guardcheck) runs the journal; its values are synthetic, it reads no key and it
opens no socket. The shim of tests/forge_journal.c records each step of a journal replacement
(create, write, sync, rename, dirsync) and each answer of a process, and stops it at a chosen
step. A second process then tries the journal, the script reads the files, and the stopped
process gets SIGKILL. SIGKILL is process death: the kernel keeps what write calls took. The
unit tests of forgeguard model power loss; here every trace must also show that no answer came
while a replacement was not yet flushed through its directory.

The script needs a C compiler (CC, BLOOD_CC or cc) and Linux.
"""
import argparse
import os
from pathlib import Path
import random
import re
import shutil
import signal
import subprocess
import tempfile
import time

HERE = Path(__file__).resolve().parent
# Where a journal replacement is cut: a step of the shim, when, and whether the new journal is
# then in place. `ack` is the answer that follows.
CUTS = [
    ('create', 'before', False), ('create', 'after', False),
    ('write', 'torn', False), ('write', 'after', False),
    ('sync', 'after', False),
    ('rename', 'before', False), ('rename', 'after', True),
    ('dirsync', 'after', True),
    ('ack', 'before', True), ('ack', 'after', True),
]


def reserve(slot, digest, parent, generation=1, first=0, until=1000):
    return f'reserve:{slot}:{digest}:{parent}:{generation}:us:{first}:{until}'


def observe(generation, holder, first, until):
    return f'observe:{generation}:{holder}:{first}:{until}'


def held(slot, digest, parent, generation=1):
    return f'floor={slot + 1} slot={slot} digest={digest} parent={parent} generation={generation}'


def reserved(slot, digest, parent, generation=1):
    return f'ok reserve slot={slot} digest={digest} parent={parent} generation={generation} floor={slot + 1}'


def refusals(lines):
    """The error names of `err ... Error.NAME` lines; any other line as it is."""
    return [found[1] if (found := re.match(r'err \w+ Error\.(\w+)', line)) else line for line in lines]


def durable(steps):
    """Each replacement runs in order: create, write, flush, rename, flush of the directory. No
    answer comes during one, and an open or a create answers only after its own."""
    before = {'create': None, 'write': 'create', 'sync': 'write', 'rename': 'sync'}
    stage, replaced = None, 0
    for step in steps:
        kind = step.split()[0]
        if kind in before:
            assert stage == before[kind] or (kind, stage) == ('write', 'write'), steps
            stage = kind
        elif kind == 'dirsync' and stage == 'rename':
            stage, replaced = None, replaced + 1
        elif kind == 'ack':
            assert stage is None, f'answered during a replacement: {steps}'
            assert replaced or not step.startswith(('ack ok open', 'ack ok create')), steps


class Check:
    """One guardcheck process under the shim."""

    def __init__(self, lab, command, directory, *arguments, stop=None):
        lab.runs += 1
        self.out = lab.work / f'{lab.runs:05}.out'
        self.trace = lab.work / f'{lab.runs:05}.trace'
        env = dict(os.environ, LD_PRELOAD=str(lab.shim), FJ_TRACE=str(self.trace))
        if stop:
            env['FJ_STOP'] = ' '.join(map(str, stop))
        with self.out.open('wb') as out:
            self.process = subprocess.Popen([lab.binary, command, directory, *map(str, arguments)],
                                            env=env, stdin=subprocess.PIPE, stdout=out, stderr=subprocess.PIPE)
        lab.processes.append(self.process)

    def lines(self):
        return self.out.read_text().splitlines()

    def steps(self):
        return self.trace.read_text().splitlines() if self.trace.exists() else []  # killed before the shim

    def stopped(self):
        """Wait until the shim stops the process at its cut."""
        _, status = os.waitpid(self.process.pid, os.WUNTRACED)
        if not os.WIFSTOPPED(status):
            self.process.returncode = os.waitstatus_to_exitcode(status)
            raise AssertionError(f'ran past the cut: {self.lines()} {self.steps()}')
        return self

    def waiting(self, pauses=1):
        """Wait until the process is in its `pauses`th pause."""
        deadline = time.monotonic() + 20
        while self.lines().count('paused') < pauses:
            assert self.process.poll() is None and time.monotonic() < deadline, self.lines()
            time.sleep(0.002)
        return self

    def go(self):
        self.process.stdin.write(b'\n')
        self.process.stdin.flush()

    def kill(self):
        self.process.kill()
        assert self.process.wait() == -signal.SIGKILL, self.process.returncode
        durable(self.steps())
        return self.lines()

    def finish(self, status=0):
        _, errors = self.process.communicate(timeout=30)
        assert self.process.returncode == status, (self.process.returncode, self.lines(), errors)
        durable(self.steps())
        return self.lines()


class Lab:
    def __init__(self, binary, work):
        self.binary, self.work = Path(binary).resolve(), work
        self.processes, self.runs, self.directories = [], 0, 0
        self.shim = work / 'shim.so'
        compiler = os.getenv('CC') or os.getenv('BLOOD_CC') or 'cc'
        subprocess.run([compiler, '-O2', '-shared', '-fPIC', '-Wall', '-Wextra', '-Werror',
                        HERE / 'forge_journal.c', '-o', self.shim, '-ldl'], check=True)

    def directory(self, source=None):
        """A journal directory in a parent of its own: new, or a copy of `source`."""
        self.directories += 1
        path = self.work / f'j{self.directories}' / 'producer'
        path.parent.mkdir()
        if source:
            shutil.copytree(source, path)
        return path

    def create(self, directory, floor=0, stop=None):
        return Check(self, 'create', directory, 'us', floor, stop=stop)

    def session(self, directory, *operations, who='us', stop=None):
        return Check(self, 'session', directory, who, *operations, stop=stop)

    def ask(self, directory, *operations, who='us', status=0):
        return self.session(directory, *operations, who=who).finish(status)

    def refused(self, directory):
        """While another process holds the journal, this one gets nothing."""
        assert self.ask(directory, 'held', status=3) == ['err open Error.Busy']
        assert self.create(directory).finish() == ['err create Error.Busy']

    def acknowledged(self):
        """A journal whose slot 40 holds digest 10, answered by a process that then was killed."""
        directory = self.directory()
        assert self.create(directory).finish() == ['ok create']
        holder = self.session(directory, reserve(40, 10, 1), 'pause').waiting()
        assert holder.kill() == ['ok open floor=0 held=none', reserved(40, 10, 1), 'paused']
        return directory


def image(directory):
    return (directory / 'journal').read_bytes()


def staged(directory):
    """The files that are to become the journal."""
    return [path.read_bytes() for path in directory.iterdir() if 'journal' in path.name and path.name != 'journal']


def after_cut(directory, step, when, old, new):
    """What a process stopped at this cut has left: a whole journal, and the temp file."""
    in_place = next(there for s, w, there in CUTS if (s, w) == (step, when))
    assert image(directory) == (new if in_place else old)
    temps = staged(directory)
    if (step, when) == ('write', 'torn'):
        assert len(temps) == 1 and 0 < len(temps[0]) < len(new) and new.startswith(temps[0]), temps
    else:
        whole = [('write', 'after'), ('sync', 'after'), ('rename', 'before')]
        assert temps == ([new] if (step, when) in whole else [b''] if (step, when) == ('create', 'after') else [])
    return in_place


def contention(lab):
    """One process holds the journal at a time, and its death frees it."""
    directory = lab.acknowledged()
    holder = lab.session(directory, 'pause', reserve(41, 11, 2), 'pause').waiting()
    before = image(directory)
    others = [lab.session(directory, 'held') for _ in range(4)] + [lab.session(directory, who='them')]
    for other in others:
        assert other.finish(3) == ['err open Error.Busy']
    lab.refused(directory)
    assert image(directory) == before
    # A program that the holder starts gets no descriptor of the lock.
    descriptors = [fd for fd in Path(f'/proc/{holder.process.pid}/fd').iterdir()
                   if os.readlink(fd) == str(directory)]
    assert len(descriptors) == 1
    info = Path(f'/proc/{holder.process.pid}/fdinfo/{descriptors[0].name}').read_text()
    assert int(re.search(r'flags:\s*(\d+)', info)[1], 8) & os.O_CLOEXEC, info
    holder.go()
    holder.waiting(2)
    lab.refused(directory)
    assert holder.kill() == ['ok open ' + held(40, 10, 1), 'paused', reserved(41, 11, 2), 'paused']
    assert lab.ask(directory, 'held') == ['ok open ' + held(41, 11, 2), 'ok held ' + held(41, 11, 2)]


def create_death(lab):
    """Death while a journal is created: no journal, or the whole one."""
    reference = lab.directory()
    lab.create(reference, 40).finish()
    new = image(reference)
    for step, when, in_place in CUTS:
        directory = lab.directory()
        creator = lab.create(directory, 40, stop=(step, 1, when)).stopped()
        if step != 'ack':  # create releases the lock before it answers
            lab.refused(directory)
        assert (directory / 'journal').exists() == in_place
        if in_place:
            assert image(directory) == new
        answered = creator.kill()
        assert answered == (['ok create'] if (step, when) == ('ack', 'after') else [])
        if in_place:
            assert lab.create(directory).finish() == ['err create Error.Exists']
        else:
            assert lab.ask(directory, status=3) == ['err open Error.Missing']
            assert lab.create(directory, 40).finish() == ['ok create']
        got = lab.ask(directory, reserve(39, 9, 1), reserve(40, 10, 1))
        assert got[0] == 'ok open floor=40 held=none', got
        assert refusals(got[1:]) == ['Closed', reserved(40, 10, 1)], got


def reserve_death(lab):
    """Death inside the save of a new intent. The acknowledged one stays, the new one is whole
    or absent, and no slot takes a second candidate once one is answered or stored."""
    source = lab.acknowledged()
    old = image(source)
    reference = lab.directory(source)
    lab.ask(reference, reserve(41, 11, 2))
    new = image(reference)
    for step, when, _ in CUTS:
        directory = lab.directory(source)
        # Occurrence 1 of each step is the rewrite of the open, 2 the save of the intent.
        producer = lab.session(directory, reserve(41, 11, 2), stop=(step, 2, when)).stopped()
        lab.refused(directory)
        in_place = after_cut(directory, step, when, old, new)
        answered = producer.kill()
        assert answered[1:] == ([reserved(41, 11, 2)] if (step, when) == ('ack', 'after') else []), answered
        state = held(41, 11, 2) if in_place else held(40, 10, 1)
        assert lab.ask(directory) == [f'ok open {state}']
        assert image(directory) == (new if in_place else old)
        got = lab.ask(directory, reserve(40, 99, 1), reserve(41, 99, 2), reserve(41, 11, 2))[1:]
        if in_place:
            assert refusals(got) == ['Closed', 'Conflict', reserved(41, 11, 2)], got
        else:
            # The interrupted candidate was never answered, so another one may take slot 41.
            assert refusals(got) == ['Conflict', reserved(41, 99, 2), 'Conflict'], got


def open_death(lab):
    """Repeated death inside the rewrite of an open, on a journal that an earlier death left in
    place before its directory was flushed."""
    directory = lab.acknowledged()
    producer = lab.session(directory, reserve(41, 11, 2), stop=('rename', 2, 'after')).stopped()
    assert producer.kill() == ['ok open ' + held(40, 10, 1)]
    new = image(directory)
    for step, when, _ in CUTS:
        reader = lab.session(directory, stop=(step, 1, when)).stopped()
        lab.refused(directory)
        assert image(directory) == new
        answered = reader.kill()
        assert answered == (['ok open ' + held(41, 11, 2)] if (step, when) == ('ack', 'after') else [])
        assert image(directory) == new
    got = lab.ask(directory, reserve(40, 10, 1), reserve(41, 99, 2), reserve(41, 11, 2))
    assert got[0] == 'ok open ' + held(41, 11, 2), got
    assert refusals(got[1:]) == ['Closed', 'Conflict', reserved(41, 11, 2)], got


def handover(lab):
    """Death inside the save of a grant to another producer: the old owner or the new one."""
    source = lab.acknowledged()
    old = image(source)
    give = observe(2, 'them', 50, 1000)
    reference = lab.directory(source)
    lab.ask(reference, give)
    new = image(reference)
    for step, when, _ in CUTS:
        directory = lab.directory(source)
        producer = lab.session(directory, give, stop=(step, 2, when)).stopped()
        lab.refused(directory)
        in_place = after_cut(directory, step, when, old, new)
        answered = producer.kill()
        assert answered[1:] == (['ok observe ' + held(40, 10, 1)] if (step, when) == ('ack', 'after') else [])
        got = lab.ask(directory, reserve(40, 10, 1), reserve(41, 11, 2))[1:]
        if not in_place:
            assert got == [reserved(40, 10, 1), reserved(41, 11, 2)], got
            continue
        assert refusals(got) == ['Superseded', 'Superseded'], got
        # A later grant to us gives back no slot that the other producer got.
        got = lab.ask(directory, reserve(60, 13, 3, 3, until=2000), reserve(45, 14, 4, 3, until=2000))[1:]
        assert refusals(got) == ['Contested', reserved(45, 14, 4, 3)], got


def revocation(lab):
    """A revocation and a conflicting grant that a process answered survive its death."""
    directory = lab.acknowledged()
    holder = lab.session(directory, observe(2, 'us', 0, 0), 'pause').waiting()
    assert holder.kill()[1] == 'ok observe ' + held(40, 10, 1)
    got = lab.ask(directory, reserve(40, 10, 1), reserve(41, 11, 2, 2, until=0))[1:]
    assert refusals(got) == ['Superseded', 'OutsideGrant'], got
    holder = lab.session(directory, observe(2, 'them', 0, 0), 'pause').waiting()
    assert refusals(holder.kill()[1:2]) == ['ConflictingGrant']
    got = lab.ask(directory, reserve(41, 11, 2, 2), reserve(41, 11, 2, 3))[1:]
    assert refusals(got) == ['ConflictingGrant', reserved(41, 11, 2, 3)], got


def race(lab, rounds=40, producers=4):
    """Processes that ask for one slot at once, one of them killed at a random moment in every
    second round: at most one candidate is ever answered, and the journal holds it."""
    source = lab.acknowledged()
    chance = random.Random(1)
    contended, winners = 0, 0
    for number in range(rounds):
        directory = lab.directory(source)
        waiting = [(digest, lab.session(directory, reserve(41, digest, 2))) for digest in range(20, 20 + producers)]
        victim = None
        if number % 2:
            victim, check = chance.choice(waiting)
            time.sleep(chance.random() * 0.01)
            check.process.kill()
        answered = []
        while waiting:
            digest, check = waiting.pop(0)
            check.process.communicate(timeout=30)
            assert check.process.returncode in (0, 3, -signal.SIGKILL), check.lines()
            durable(check.steps())
            lines = check.lines()
            if lines == ['err open Error.Busy']:
                contended += 1
                waiting.append((digest, lab.session(directory, reserve(41, digest, 2))))
                continue
            for line in lines[1:]:
                if line == reserved(41, digest, 2):
                    answered.append(digest)
                else:
                    assert refusals([line]) == ['Conflict'], lines
        assert len(answered) <= 1, answered
        final = lab.ask(directory)[0]
        if answered:
            winners += 1
            assert final == 'ok open ' + held(41, answered[0], 2), final
        else:
            # Only the killed process can have left an intent that it did not answer.
            assert victim is not None and final == 'ok open ' + held(41, victim, 2), (victim, final)
    assert contended and winners >= rounds // 2, (contended, winners)
    print(f'   race: {rounds} rounds of {producers}, {contended} busy refusals, {winners} answered intents')


def replaced_directory(lab):
    """Move a locked directory during each kind of replacement. Never acknowledge the
    displaced intent or touch a new holder's journal at the old path."""
    for operation in ('create', 'open', 'reserve'):
        directory = lab.directory()
        cut = ('create', 2 if operation == 'reserve' else 1, 'before')
        if operation == 'create':
            first = lab.create(directory, stop=cut).stopped()
        else:
            assert lab.create(directory).finish() == ['ok create']
            first = lab.session(directory, reserve(40, 10, 1), stop=cut).stopped()
        directory.rename(directory.with_name('moved'))
        assert lab.create(directory).finish() == ['ok create']
        assert lab.ask(directory, reserve(40, 99, 1))[1] == reserved(40, 99, 1)
        before = image(directory)
        first.process.send_signal(signal.SIGCONT)
        answers = first.finish(3 if operation == 'open' else 0)
        assert answers[-1] == f'err {operation} Error.Poisoned', answers
        assert image(directory) == before, operation
        assert lab.ask(directory)[0] == 'ok open ' + held(40, 99, 1)


CASES = {
    'contention': contention,
    'create-death': create_death,
    'reserve-death': reserve_death,
    'open-death': open_death,
    'handover': handover,
    'revocation': revocation,
    'race': race,
    'replaced-directory': replaced_directory,
}


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument('binary', help='guardcheck')
    parser.add_argument('--case', action='append', choices=CASES, help='run only these')
    arguments = parser.parse_args()
    with tempfile.TemporaryDirectory(prefix='forge-journal-') as work:
        lab = Lab(arguments.binary, Path(work))
        try:
            for name in arguments.case or CASES:
                started = time.monotonic()
                CASES[name](lab)
                print(f'ok {name} ({time.monotonic() - started:.2f} s)', flush=True)
        finally:
            for process in lab.processes:
                if process.poll() is None:
                    process.kill()
                    process.wait()
    print(f'{lab.runs} guardcheck processes')


if __name__ == '__main__':
    main()
