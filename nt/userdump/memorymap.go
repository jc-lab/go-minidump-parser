package userdump

// memoryMap is the captured ranges of process memory, kept disjoint: a
// range that overlaps one already recorded only adds the part not yet
// covered, so the earlier source wins. Memory64List is recorded first, then
// MemoryList, then the thread stacks the thread list describes.
//
// ntoseye keeps them in a BTreeMap (start -> (length, file offset)); Go has
// no ordered map, so this is a treap keyed by start. A sorted slice would
// make each out-of-order insert O(n), which a dump listing up to
// maxMemoryRanges ranges in reverse could drive for hours.
type memoryMap struct {
	root *memoryNode
	seed uint64
}

type memoryNode struct {
	start, length, offset uint64
	priority              uint64
	left, right           *memoryNode
}

// nextPriority is a xorshift sequence: deterministic, and enough to keep
// the treap balanced for any insertion order.
func (m *memoryMap) nextPriority() uint64 {
	if m.seed == 0 {
		m.seed = 0x9e37_79b9_7f4a_7c15
	}
	m.seed ^= m.seed << 13
	m.seed ^= m.seed >> 7
	m.seed ^= m.seed << 17
	return m.seed
}

// floor is the recorded range with the greatest start <= key.
func (m *memoryMap) floor(key uint64) *memoryNode {
	var best *memoryNode
	for n := m.root; n != nil; {
		if n.start <= key {
			best = n
			n = n.right
		} else {
			n = n.left
		}
	}
	return best
}

// ceiling is the recorded range with the least start >= key.
func (m *memoryMap) ceiling(key uint64) *memoryNode {
	var best *memoryNode
	for n := m.root; n != nil; {
		if n.start >= key {
			best = n
			n = n.left
		} else {
			n = n.right
		}
	}
	return best
}

func (m *memoryMap) insert(start, length, offset uint64) {
	m.root = treapInsert(m.root, &memoryNode{start: start, length: length, offset: offset, priority: m.nextPriority()})
}

// treapInsert inserts node, whose start is not yet a key, under root.
func treapInsert(root, node *memoryNode) *memoryNode {
	if root == nil {
		return node
	}
	if node.start < root.start {
		root.left = treapInsert(root.left, node)
		if root.left.priority > root.priority {
			pivot := root.left
			root.left = pivot.right
			pivot.right = root
			return pivot
		}
	} else {
		root.right = treapInsert(root.right, node)
		if root.right.priority > root.priority {
			pivot := root.right
			root.right = pivot.left
			pivot.left = root
			return pivot
		}
	}
	return root
}

// add records start..start+length (which must not overflow), stored at
// file offset offset, where no recorded range covers it yet.
func (m *memoryMap) add(start, length, offset uint64) {
	cursor := start
	end := start + length
	for cursor < end {
		// The recorded range containing or after cursor.
		if containing := m.floor(cursor); containing != nil && cursor < containing.start+containing.length {
			cursor = min(containing.start+containing.length, end)
			continue
		}
		next := end
		if after := m.ceiling(cursor); after != nil {
			next = min(after.start, end)
		}
		m.insert(cursor, next-cursor, offset+(cursor-start))
		cursor = next
	}
}

// ranges are the recorded ranges, sorted by start.
func (m *memoryMap) ranges() []MemoryRange {
	out := []MemoryRange{}
	var walk func(*memoryNode)
	walk = func(n *memoryNode) {
		for n != nil {
			walk(n.left)
			out = append(out, MemoryRange{Start: n.start, Length: n.length, Offset: n.offset})
			n = n.right
		}
	}
	walk(m.root)
	return out
}

// readU32 is the u32 at address in the captured memory recorded so far.
func (m *memoryMap) readU32(data []byte, address uint64) (uint32, bool) {
	r := m.floor(address)
	if r == nil {
		return 0, false
	}
	within := address - r.start
	if within > ^uint64(0)-4 || within+4 > r.length {
		return 0, false
	}
	at := r.offset + within
	if at < r.offset {
		return 0, false
	}
	return u32At(data, at)
}
