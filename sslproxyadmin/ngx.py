"""nginx configuration as a tree that keeps every byte of the file except for what is changed."""
from __future__ import annotations

import re


class ModelError(Exception):
    pass


def need(ok, msg):
    if not ok:
        raise ModelError(msg)


class NgxError(Exception):
    pass


TOKEN = re.compile(r'''(?P<space>(?:\s+|\#[^\n]*)+)|(?P<end>[;{}])|(?P<word>(?:"(?:\\.|[^"\\])*"|'(?:\\.|[^'\\])*'|\\.|\$\{|[^\s;{}"'\\])(?:\\.|\$\{[^}]*\}|[^\s;{}\\])*)''', re.S)


def unquote(s: str) -> str:
    if len(s) > 1 and s[0] == s[-1] and s[0] in "\"'":
        return re.sub(r"\\([\"'\\])", r"\1", s[1:-1])
    return s


def quote(s: str) -> str:
    """Quotes a value only when nginx needs it."""
    s = str(s)
    if "\n" in s or "\r" in s or "\0" in s:
        raise NgxError("a value must be on one line")
    if s and not re.search(r"[\s;{}\"'\\#]", s):
        return s
    return '"' + s.replace("\\", "\\\\").replace('"', '\\"') + '"'


class Node:
    """One directive. `pre` is the white space and comments before it, `head` its own text, `tail` what is before the closing brace."""
    __slots__ = ("pre", "head", "name", "raw", "block", "tail")

    def __init__(self, name, raw=(), block=None, pre="\n"):
        self.pre, self.name, self.raw, self.block, self.tail = pre, name, list(raw), block, "\n"
        self._head()

    def _head(self):
        self.head = " ".join([self.name, *self.raw]) + (" {" if self.block is not None else ";")

    @property
    def args(self) -> list[str]:
        return [unquote(a) for a in self.raw]

    def set(self, *args):
        """New values; a directive that already has them keeps its text."""
        args = [str(a) for a in args]
        if args != self.args:
            self.raw = [quote(a) for a in args]
            self._head()

    def text(self) -> str:
        if self.block is None:
            return self.pre + self.head
        return self.pre + self.head + "".join(n.text() for n in self.block) + self.tail + "}"

    # ---- children
    def all(self, name):
        return [n for n in self.block if n.name == name]

    def get(self, name, default=None):
        """Values of the last directive of this name."""
        l = self.all(name)
        return l[-1].args if l else default

    def indent(self) -> str:
        for n in self.block:
            m = re.search(r"\n([ \t]*)$", n.pre)
            if m:
                return m.group(1)
        m = re.search(r"\n([ \t]*)$", self.pre)
        return (m.group(1) if m else "") + "    "

    def add(self, name, *args, block=None, after=None, before=None):
        ind = self.indent()
        n = Node(name, [quote(a) for a in args], block, "\n" + ind)
        if block is not None:
            n.tail = "\n" + ind
        at = len(self.block)
        for i, c in enumerate(self.block):
            if before and c.name in before:
                at = i
                break
            if after and c.name in after:
                at = i + 1
        self.block.insert(at, n)
        return n

    def put(self, name, *args, **where):
        """Sets a directive that can be there once."""
        l = self.all(name)
        if l:
            l[-1].set(*args)
            return l[-1]
        return self.add(name, *args, **where)

    def drop(self, node):
        i = self.block.index(node)
        keep = node.pre.split("\n", 1)[0]                        # a comment at the end of the previous line stays
        self.block.pop(i)
        if keep.strip():
            if i < len(self.block):
                self.block[i].pre = keep + self.block[i].pre
            else:
                self.tail = keep + self.tail

    def remove(self, name, match=None):
        for n in [n for n in self.all(name) if match is None or match(n)]:
            self.drop(n)


def parse(text: str) -> Node:
    """The root node has children and no head."""
    root = Node("", (), [])
    root.pre = root.head = root.tail = ""
    stack, pos, pre, words, start = [root], 0, "", [], 0
    while pos < len(text):
        m = TOKEN.match(text, pos)
        if not m:
            raise NgxError(f"line {text.count(chr(10), 0, pos) + 1}: unexpected text")
        kind, s = m.lastgroup, m.group()
        if kind == "space":
            if not words:
                pre += s
        elif kind == "word":
            if not words:
                start = pos
            words.append(s)
        elif s == "}":
            if words or len(stack) < 2:
                raise NgxError(f"line {text.count(chr(10), 0, pos) + 1}: unexpected }}")
            stack.pop().tail = pre
            pre = ""
        else:
            if not words:
                raise NgxError(f"line {text.count(chr(10), 0, pos) + 1}: unexpected {s}")
            n = Node(words[0], words[1:], [] if s == "{" else None, pre)
            n.head = text[start:m.end()]
            stack[-1].block.append(n)
            if s == "{":
                stack.append(n)
            pre, words = "", []
        pos = m.end()
    if words or len(stack) > 1:
        raise NgxError("the file ends in the middle of a directive")
    root.tail = pre
    return root


def dump(root: Node) -> str:
    return "".join(n.text() for n in root.block) + root.tail
