#
# Copyright (c) 2024 Palo Alto Networks, Inc.
#
# Permission to use, copy, modify, and distribute this software for any
# purpose with or without fee is hereby granted, provided that the above
# copyright notice and this permission notice appear in all copies.
#
# THE SOFTWARE IS PROVIDED "AS IS" AND THE AUTHOR DISCLAIMS ALL WARRANTIES
# WITH REGARD TO THIS SOFTWARE INCLUDING ALL IMPLIED WARRANTIES OF
# MERCHANTABILITY AND FITNESS. IN NO EVENT SHALL THE AUTHOR BE LIABLE FOR
# ANY SPECIAL, DIRECT, INDIRECT, OR CONSEQUENTIAL DAMAGES OR ANY DAMAGES
# WHATSOEVER RESULTING FROM LOSS OF USE, DATA OR PROFITS, WHETHER IN AN
# ACTION OF CONTRACT, NEGLIGENCE OR OTHER TORTIOUS ACTION, ARISING OUT OF
# OR IN CONNECTION WITH THE USE OR PERFORMANCE OF THIS SOFTWARE.
#

from collections import defaultdict
from contextlib import contextmanager
import csv
import io
import os
import re
import stat
import tarfile
import tempfile
import time
import treelib
from typing import Iterator, Optional, TextIO, Union

NAME_PREFIX = 'LINK-'
NAME_RE = r'^%s%s$' % (NAME_PREFIX, '[A-F0-9]{26,26}')
NAME_RE_SCM = r'^%s%s$' % (NAME_PREFIX, '[A-F0-9]{58,58}')
FIELDNAMES_FINGERPRINTS = [
    'type',
    'sha256',
]


class UtilError(Exception):
    pass


@contextmanager
def open_csv_source(
        source: Union[str, bytes],
        *,
        encoding: str = 'utf-8'
) -> Iterator[TextIO]:
    if isinstance(source, str):
        f = open(source, 'r', encoding=encoding, newline='')
        try:
            yield f
        finally:
            f.close()
    else:
        bio = io.BytesIO(source)
        tio = io.TextIOWrapper(bio, encoding=encoding, newline='')
        try:
            yield tio
        finally:
            tio.close()


@contextmanager
def atomic_write(
        path: Union[str, os.PathLike[str]],
        *,
        encoding: str = 'utf-8',
        newline: Optional[str] = None,
) -> Iterator[TextIO]:
    # Resolve symlinks so we replace the target, not the link itself.
    path = os.path.realpath(path)
    temp_path: Optional[str] = None

    try:
        with tempfile.NamedTemporaryFile(
                mode='w',
                encoding=encoding,
                newline=newline,
                dir=os.path.dirname(path),
                prefix='.%s.' % os.path.basename(path),
                suffix='.tmp',
                delete=False) as f:
            temp_path = f.name

            # NamedTemporaryFile creates 0600; match what open(path, 'w')
            # would have given: the existing file's mode, or 0666 & ~umask
            # for a new file.
            try:
                mode = stat.S_IMODE(os.stat(path).st_mode)
            except FileNotFoundError:
                # XXX umask is process-wide; temporarily clearing it is
                # unsafe if another thread creates a file concurrently.
                umask = os.umask(0)
                os.umask(umask)
                mode = 0o666 & ~umask
            os.chmod(temp_path, mode)

            yield f

            # Flush and sync file contents before replacement.
            f.flush()
            os.fsync(f.fileno())

        os.replace(temp_path, path)
        temp_path = None  # replaced; nothing left to clean up
    finally:
        if temp_path is not None:
            try:
                os.unlink(temp_path)
            except OSError:
                # Cleanup must not mask the original exception.
                pass


def s1_in_s2(s1: str, s2: Union[str, list[str]]) -> bool:
    if isinstance(s2, str):
        return s1 == s2
    elif isinstance(s2, list):
        return s1 in s2
    else:
        raise ValueError('Invalid type for s2. '
                         'Must be a string or a list of strings.')


def is_writable(path: str) -> bool:
    # Check if the file exists
    if os.path.exists(path):
        # If the file exists, check if it is writable
        return os.access(path, os.W_OK)
    else:
        # If the file doesn't exist, check if the directory is writable
        parent_dir = os.path.dirname(path) or '.'
        return os.access(parent_dir, os.W_OK)


def read_cert_archive(*,
                      path: Optional[str] = None,
                      fileobj=None) -> dict[str, tuple[str, bytes]]:
    def parse_name(name):
        pat = (r'^(intermediate|root)/'
               r'[0-9A-F]{64,64}\.pem$')
        if not re.search(pat, name):
            e = 'malformed path in archive: %s' % name
            raise UtilError(e)
        type_, pem = os.path.split(name)
        sha256 = pem[:64]

        return type_, sha256

    data = {}
    try:
        with tarfile.open(name=path, fileobj=fileobj, mode='r') as tar:
            for member in tar:
                if member.name in ['root', 'intermediate']:
                    continue
                cert_type, sha256 = parse_name(member.name)
                if not member.isfile():
                    raise UtilError(
                        'not a regular file in archive: %s' % member.name)
                f = tar.extractfile(member)
                content = f.read()
                data[sha256] = (cert_type, content)

    except (tarfile.TarError, OSError) as e:
        raise UtilError(str(e))

    return data


def write_cert_archive(*,
                       path: str,
                       data: dict[str, tuple[str, Union[str, bytes]]]):
    try:
        with tarfile.open(name=path, mode='w:gz') as tar:
            for k, v in data.items():
                name = os.path.join(v[0], k + '.pem')
                member = tarfile.TarInfo(name=name)
                member.size = len(v[1])
                member.mtime = time.time()
                content = (v[1].encode() if isinstance(v[1], str)
                           else v[1])
                f = io.BytesIO(content)
                tar.addfile(member, fileobj=f)
    except (tarfile.TarError, OSError) as e:
        raise UtilError(str(e))


def hash_to_name(*, sha256: str) -> str:
    # PAN-OS certificate-name max len 63
    # Panorama certificate-name max len 31
    # PAN-99186 won't do
    x = NAME_PREFIX + sha256
    return x[0:31]


def hash_to_name_scm(*, sha256: str) -> str:
    x = NAME_PREFIX + sha256
    return x[0:63]


def read_fingerprints(*, path: str) -> list[dict[str, str]]:
    try:
        with open(path, 'r', newline='') as csvfile:
            reader = csv.DictReader(csvfile,
                                    dialect='unix')
            fieldnames = set(reader.fieldnames or [])
            if fieldnames != set(FIELDNAMES_FINGERPRINTS):
                raise UtilError('Invalid CSV')

            x = []
            for row in reader:
                x.append(row)
    except OSError as e:
        raise UtilError(str(e))

    return x


def write_fingerprints(*, path: str, data: list[dict[str, str]]):
    try:
        with open(path, 'w', newline='') as csvfile:
            writer = csv.DictWriter(csvfile,
                                    dialect='unix',
                                    fieldnames=FIELDNAMES_FINGERPRINTS)
            writer.writeheader()
            for x in data:
                row = {
                    'type': x['type'],
                    'sha256': x['sha256'],
                }
                writer.writerow(row)

    except OSError as e:
        raise UtilError(str(e))


def tree_to_dict(*, tree: treelib.Tree) -> dict:
    nodes = []

    for node in tree.all_nodes():
        parent = tree.parent(node.identifier)
        parent = parent if parent is None else parent.identifier
        x = {
            'identifier': node.identifier,
            'tag': node.tag,
            'data': node.data,
            'parent': parent,
        }
        nodes.append(x)

    return {'nodes': nodes}


def dict_to_tree(*, data: dict) -> treelib.Tree:
    root = {
        'identifier': 0,
        'tag': 'Root',
        'parent': None,
        'data': None,
    }

    if ('nodes' not in data or
       data['nodes'][0] != root):
        raise UtilError('Malformed tree dict')

    tree = treelib.Tree()

    for x in data['nodes']:
        tree.create_node(
            identifier=x['identifier'],
            tag=x['tag'],
            parent=x['parent'],
            data=x['data'])

    return tree


def stats_from_tree(*, tree: treelib.Tree) -> dict[str, Union[float, int]]:
    all_nodes = tree.all_nodes()
    root_nodes = [node for node in all_nodes
                  if tree.parent(node.identifier) is not None and
                  tree.parent(node.identifier).identifier == 0]
    roots_with_no_children = [node for node in root_nodes
                              if not len(tree.children(node.identifier))]
    children_counts = [len(tree.children(node.identifier))
                       for node in all_nodes]
    node_depths = [tree.depth(node.identifier) for node in all_nodes]
    level_counts = defaultdict(int)
    for x in node_depths:
        level_counts[x] += 1

    stats = {
        'total_nodes': len(all_nodes),  # includes root node
        'total_roots': len(root_nodes),
        'roots_with_no_children': len(roots_with_no_children),
        'total_intermediates': len(all_nodes) - 1 - len(root_nodes),
        'maximum_depth': max(node_depths, default=0),
        'average_depth':
        sum(node_depths) / len(node_depths) if node_depths else 0,
        'maximum_breadth': max(level_counts.values(), default=0),
        'maximum_children': max(children_counts, default=0),
        'average_children':
        sum(children_counts) / len(children_counts) if children_counts else 0,
        'nodes_with_10+_children': sum(1 for c in children_counts if c >= 10),
        'nodes_with_50+_children': sum(1 for c in children_counts if c >= 50),
        'nodes_with_100+_children':
        sum(1 for c in children_counts if c >= 100),
        'leaf_nodes': sum(1 for c in children_counts if c == 0),
    }

    return stats
