"""The few CBOR reads that the client checks need: item boundaries and plain values."""


def head(data, at):
    """(major type, argument or None when indefinite, end of the head), or None if truncated."""
    if at >= len(data):
        return None
    major, info = data[at] >> 5, data[at] & 31
    if info < 24:
        return major, info, at + 1
    if info == 31:
        return major, None, at + 1
    if info > 27:
        raise ValueError(f"reserved CBOR additional information {info}")
    end = at + 1 + (1 << (info - 24))
    if end > len(data):
        return None
    return major, int.from_bytes(data[at + 1:end], "big"), end


def scan(data, at, pending):
    """Skip the rest of an item from `at`; `pending` holds the items left at each depth, -1
    until a break. Returns (end, at, pending). `end` is None when `data` ends inside the item;
    pass the returned `at` and `pending` again when more data is there."""
    while pending:
        if pending[-1] == 0:
            pending.pop()
            continue
        if at >= len(data):
            break
        if pending[-1] == -1 and data[at] == 0xff:
            pending.pop()
            at += 1
            continue
        parsed = head(data, at)
        if parsed is None:
            break
        major, arg, after = parsed
        if major in (2, 3) and arg is not None and after + arg > len(data):
            break
        if pending[-1] > 0:
            pending[-1] -= 1
        at = after
        if major in (2, 3):
            if arg is None:
                pending.append(-1)
            else:
                at += arg
        elif major in (4, 5):
            pending.append(-1 if arg is None else arg * (major - 3))
        elif major == 6:
            pending.append(1)
    return None if pending else at, at, pending


def skip(data, at):
    """The end of the item at `at`, or None if `data` ends inside it."""
    return scan(data, at, [1])[0]


def items(data, at):
    """The (start, end) of each element of the array or map at `at`; map keys and values
    alternate."""
    major, arg, at = head(data, at)
    if major not in (4, 5):
        raise ValueError(f"not an array or map: major type {major}")
    count = None if arg is None else arg * (major - 3)
    found = []
    while (data[at] != 0xff) if count is None else len(found) < count:
        end = skip(data, at)
        found.append((at, end))
        at = end
    return found


def value(data, at=0):
    """The item at `at` as ints, bytes, str, lists, dicts, bools and None; tags dropped."""
    major, arg, after = head(data, at)
    if major == 0:
        return arg
    if major == 1:
        return -1 - arg
    if major in (2, 3):
        if arg is None:
            parts = b""
            while data[after] != 0xff:
                _, size, start = head(data, after)
                parts += bytes(data[start:start + size])
                after = start + size
        else:
            parts = bytes(data[after:after + arg])
        return parts if major == 2 else parts.decode()
    if major == 4:
        return [value(data, start) for start, _ in items(data, at)]
    if major == 5:
        found = [value(data, start) for start, _ in items(data, at)]
        return {freeze(key): entry for key, entry in zip(found[::2], found[1::2])}
    if major == 6:
        return value(data, after)
    return {20: False, 21: True, 22: None, 23: None}.get(arg, arg)


def freeze(key):
    return tuple(freeze(part) for part in key) if isinstance(key, list) else key
