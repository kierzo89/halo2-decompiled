"""Exercise retail 0x91f00 and its rebuilt wrapper with a controlled callee.

From a built checkout of b0dec59 with Unicorn installed, run
python tools/trace_team_balance_wrapper.py. The entry register assignments
below are specific to these builds. This measures behavior at the call
boundary and on return. Use tools/check.py to measure a byte match.
"""
import re
import struct
from pathlib import Path

from unicorn import UC_ARCH_X86, UC_HOOK_CODE, UC_MODE_32, Uc
from unicorn.x86_const import UC_X86_REG_EAX as EAX, UC_X86_REG_ECX as ECX
from unicorn.x86_const import UC_X86_REG_EDX as EDX, UC_X86_REG_ESP as ESP

from pe import Pe
from xbe import load


ROSTER = 0x02000000
STACK = 0x02011000
STOP = 0x02020000


def words(*values):
    return b''.join(struct.pack('<I', value & 0xffffffff) for value in values)


def read_words(cpu, address, count):
    return struct.unpack(f'<{count}I', bytes(cpu.mem_read(address, count * 4)))


def wrapper(image, entry, callee, count_register, extra_register):
    cpu = Uc(UC_ARCH_X86, UC_MODE_32)
    page = min(entry, callee) & ~4095
    end = (max(entry + 190, callee + 3) + 4095) & ~4095
    cpu.mem_map(page, end - page)
    cpu.mem_write(entry, image.read(entry, 190))
    # The hook supplies the callee outputs. RET 28 discards its seven stack arguments.
    cpu.mem_write(callee, b'\xc2\x1c\x00')
    cpu.mem_map(ROSTER, STOP - ROSTER + 4096)

    def run(ids, extra, success, imbalance, limit):
        args = (4, 4, 1, 2, 7, 1, limit)
        cpu.mem_write(STACK - 256, bytes([0xa5]) * 512)
        cpu.mem_write(STACK, words(STOP, *args))
        if ids:
            cpu.mem_write(ROSTER, words(*ids))
        cpu.reg_write(ESP, STACK)
        cpu.reg_write(ECX, ROSTER)
        cpu.reg_write(count_register, len(ids))
        cpu.reg_write(extra_register, extra)
        observations = []

        def observe(cpu, address, size, user_data):
            total = cpu.reg_read(EAX)
            assert total == len(ids) + extra
            observations.append(read_words(cpu, cpu.reg_read(EDX), total))
            params = read_words(cpu, cpu.reg_read(ESP) + 4, 7)
            assert params[:-1] == args[:6]
            assert read_words(cpu, params[-1], 1) == (0xffffffff,)
            if success:
                cpu.mem_write(params[-1], words(imbalance))
            cpu.reg_write(EAX, int(success))

        hook = cpu.hook_add(UC_HOOK_CODE, observe, begin=callee, end=callee)
        try:
            cpu.emu_start(entry, STOP, count=2000)
        finally:
            cpu.hook_del(hook)
        assert cpu.reg_read(ESP) == STACK + 32
        roster, = observations
        return roster, cpu.reg_read(EAX) & 255

    return run


def main():
    link_map = Path('build/halo2.map').read_text()

    def symbol(name):
        match = re.search(r'\?' + name + r'@@\S+\s+([0-9a-fA-F]+)', link_map)
        if not match:
            raise ValueError(f'{name} missing from build/halo2.map')
        return int(match.group(1), 16)

    retail = wrapper(load('orig/default.xbe'), 0x91f00, 0x91e30, EAX, EDX)
    rebuilt = wrapper(Pe('build/halo2.exe'), symbol('balance_teams_can_add'),
                      symbol('balance_teams_by_count'), EDX, EAX)
    cases = 0
    outcomes = [(False, 0, 0), (True, 0, 0), (True, 4, 0), (True, 4, 3), (True, 16, 15)]
    for count in range(17):
        patterns = ([i % 3 for i in range(count)], list(reversed(range(count))), [-1] * count)
        for extra in range(17 - count):
            for ids in patterns:
                next_id = max([0] + [i + 1 for i in ids])
                expected = tuple(i & 0xffffffff for i in ids) + (next_id,) * extra
                for ok, imbalance, limit in outcomes:
                    args = (ids, extra, ok, imbalance, limit)
                    open_slots = 16 - count - extra
                    accepted = ok and max(0, imbalance - open_slots) <= limit
                    assert retail(*args) == rebuilt(*args) == (expected, accepted), args
                    cases += 1
    print(f'{cases} paired cases agree at the callee boundary and on return.')


if __name__ == '__main__':
    main()
