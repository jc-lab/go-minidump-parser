package dmp

// Maps physical pages in Windows kernel crash dumps to file offsets. Ported
// from ntoseye's src/nt/dmp/parse.rs, itself adapted from kdmp-parser 0.8.1
// (MIT).

import (
	"cmp"
	"fmt"
	"slices"
	"unsafe"

	"github.com/jc-lab/go-minidump-parser/base"
)

// PhysPage is a guest-physical page and the file offset where it lives.
type PhysPage struct {
	GPA        uint64
	FileOffset uint64
}

// PhysmemMap maps guest-physical pages to the file offsets where they live,
// sorted by GPA with no GPA twice.
//
// ntoseye keeps a BTreeMap; a sorted slice serves the same lookups with
// less memory for a dump of millions of pages.
type PhysmemMap []PhysPage

// ParsedDump is a dump's header and its physical-memory map.
type ParsedDump struct {
	Headers Header64
	Physmem PhysmemMap
}

const (
	pageSize     = int(base.PageSize)
	header64Size = int(unsafe.Sizeof(Header64{}))
)

func invalid(message string) error { return base.InvalidDump(message) }

// cursor is a bounds-checked forward cursor over the mapped dump.
type cursor struct {
	data []byte
	pos  int
}

func (c *cursor) position() uint64 { return uint64(c.pos) }

func (c *cursor) take(n int) ([]byte, error) {
	end := c.pos + n
	if n < 0 || end < c.pos {
		return nil, invalid("dump cursor overflowed")
	}
	if end > len(c.data) {
		return nil, invalid("dump is truncated")
	}
	slice := c.data[c.pos:end]
	c.pos = end
	return slice, nil
}

func cursorRead[T any](c *cursor) (T, error) {
	var zero T
	bytes, err := c.take(int(unsafe.Sizeof(zero)))
	if err != nil {
		return zero, err
	}
	value, ok := decode[T](bytes)
	if !ok {
		return zero, invalid("dump is truncated")
	}
	return value, nil
}

// readFrom reads a T out of a fixed in-header buffer.
func readFrom[T any](buffer []byte, offset int) (T, error) {
	var zero T
	end := offset + int(unsafe.Sizeof(zero))
	if end < offset {
		return zero, invalid("header buffer overflowed")
	}
	if offset < 0 || end > len(buffer) {
		return zero, invalid("header buffer is too small")
	}
	value, ok := decode[T](buffer[offset:end])
	if !ok {
		return zero, invalid("header buffer is too small")
	}
	return value, nil
}

// physmemBuilder collects pages in file order. Dumps store pages in
// ascending GPA order, so a page is appended and checked against the last
// one; a dump out of that order is sorted and checked for duplicates when
// it is done.
type physmemBuilder struct {
	pages    PhysmemMap
	unsorted bool
}

func (b *physmemBuilder) insertPage(gpa, fileOffset uint64) error {
	if n := len(b.pages); n > 0 {
		last := b.pages[n-1].GPA
		if gpa == last {
			return invalid(fmt.Sprintf("duplicate physical page at %#x", gpa))
		}
		if gpa < last {
			b.unsorted = true
		}
	}
	b.pages = append(b.pages, PhysPage{GPA: gpa, FileOffset: fileOffset})
	return nil
}

func (b *physmemBuilder) finish() (PhysmemMap, error) {
	if b.unsorted {
		slices.SortStableFunc(b.pages, func(x, y PhysPage) int { return cmp.Compare(x.GPA, y.GPA) })
		for i := 1; i < len(b.pages); i++ {
			if b.pages[i].GPA == b.pages[i-1].GPA {
				return nil, invalid(fmt.Sprintf("duplicate physical page at %#x", b.pages[i].GPA))
			}
		}
	}
	if b.pages == nil {
		b.pages = PhysmemMap{}
	}
	return b.pages, nil
}

func advancePage(pageOffset uint64) (uint64, error) {
	next := pageOffset + base.PageSize
	if next < pageOffset {
		return 0, invalid("page file offset overflowed")
	}
	return next, nil
}

func remainingPageData(data []byte, pageOffset uint64) (uint64, error) {
	if pageOffset > uint64(len(data)) {
		return 0, invalid("page data offset exceeds the dump size")
	}
	return (uint64(len(data)) - pageOffset) / base.PageSize, nil
}

// pageAddress is pfn's physical address, ok=false when it overflows.
func pageAddress(first, index uint64) (uint64, bool) {
	pfn := first + index
	if pfn < first || pfn > ^uint64(0)/base.PageSize {
		return 0, false
	}
	return pfn * base.PageSize, true
}

// Parse parses the dump header and builds its physical-memory map.
func Parse(data []byte) (*ParsedDump, error) {
	c := &cursor{data: data}
	headers, err := cursorRead[Header64](c)
	if err != nil {
		return nil, err
	}

	if headers.Signature != DUMP_HEADER64_EXPECTED_SIGNATURE {
		return nil, invalid(fmt.Sprintf("bad dump signature %#x", headers.Signature))
	}
	if headers.ValidDump != DUMP_HEADER64_EXPECTED_VALID_DUMP {
		return nil, invalid(fmt.Sprintf("bad valid-dump marker %#x", headers.ValidDump))
	}

	dumpType, err := DumpTypeFromU32(headers.DumpType)
	if err != nil {
		return nil, err
	}
	var physmem PhysmemMap
	switch dumpType {
	case DumpTypeFull:
		physmem, err = fullPhysmem(&headers, c)
	case DumpTypeBmp, DumpTypeLiveKernelMemory:
		physmem, err = bmpPhysmem(c)
	default:
		physmem, err = kernelPhysmem(dumpType, c)
	}
	if err != nil {
		return nil, err
	}
	return &ParsedDump{Headers: headers, Physmem: physmem}, nil
}

// fullPhysmem builds the physical memory map for a DumpTypeFull dump.
//
// Each run describes consecutive PFNs. Page contents are packed after the
// header in run order; gaps in physical memory consume no file space.
func fullPhysmem(headers *Header64, c *cursor) (PhysmemMap, error) {
	pageOffset := c.position()
	runsBuffer := headers.PhysicalMemoryBlockBuffer[:]
	physmemDesc, err := readFrom[PhysmemDesc](runsBuffer, 0)
	if err != nil {
		return nil, err
	}
	remaining, err := remainingPageData(c.data, pageOffset)
	if err != nil {
		return nil, err
	}
	if physmemDesc.NumberOfPages > remaining {
		return nil, invalid("declared physical page count exceeds dump data")
	}

	var physmem physmemBuilder
	pageCount := uint64(0)

	for runIdx := 0; runIdx < int(physmemDesc.NumberOfRuns); runIdx++ {
		offset := int(unsafe.Sizeof(PhysmemDesc{})) + runIdx*int(unsafe.Sizeof(PhysmemRun{}))
		run, err := readFrom[PhysmemRun](runsBuffer, offset)
		if err != nil {
			return nil, invalid(fmt.Sprintf("physical memory run %d does not fit in the dump header", runIdx))
		}

		nextPageCount := pageCount + run.PageCount
		if nextPageCount < pageCount {
			return nil, invalid("physical page count overflowed")
		}
		if nextPageCount > physmemDesc.NumberOfPages {
			return nil, invalid("physical memory runs exceed number_of_pages")
		}
		remaining, err := remainingPageData(c.data, pageOffset)
		if err != nil {
			return nil, err
		}
		if run.PageCount > remaining {
			return nil, invalid(fmt.Sprintf("physical memory run %d exceeds dump page data", runIdx))
		}

		for pageIdx := uint64(0); pageIdx < run.PageCount; pageIdx++ {
			gpa, ok := pageAddress(run.BasePage, pageIdx)
			if !ok {
				return nil, invalid(fmt.Sprintf("physical address overflow in run %d page %d", runIdx, pageIdx))
			}
			if err := physmem.insertPage(gpa, pageOffset); err != nil {
				return nil, err
			}
			if pageOffset, err = advancePage(pageOffset); err != nil {
				return nil, err
			}
		}
		pageCount = nextPageCount
	}

	if pageCount != physmemDesc.NumberOfPages {
		return nil, invalid("physical memory runs do not match number_of_pages")
	}
	return physmem.finish()
}

// bmpPhysmem builds the physical memory map for a DumpTypeBmp dump.
func bmpPhysmem(c *cursor) (PhysmemMap, error) {
	bmpHeader, err := cursorRead[BmpHeader64](c)
	if err != nil {
		return nil, err
	}
	if !bmpHeader.LooksGood() {
		return nil, invalid("bmp header doesn't look right")
	}

	remainingBits := uint(bmpHeader.Pages % 8)
	bitmapSize := bmpHeader.Pages/8 + min(bmpHeader.Pages%8, 1)
	if bitmapSize > uint64(int(^uint(0)>>1)) {
		return nil, invalid("bitmap is too large to address")
	}
	// Validate the bitmap's extent before iterating over untrusted page
	// counts.
	bitmap, err := c.take(int(bitmapSize))
	if err != nil {
		return nil, err
	}

	pageOffset := bmpHeader.FirstPage
	var physmem physmemBuilder

	for bitmapIdx, b := range bitmap {
		// Ignore padding bits in the final byte.
		if bitmapIdx == len(bitmap)-1 && remainingBits != 0 {
			b &= byte(1)<<remainingBits - 1
		}
		if b == 0 {
			continue
		}

		for bitIdx := uint(0); bitIdx < 8; bitIdx++ {
			if (b>>bitIdx)&1 == 0 {
				continue
			}
			gpa, ok := pageAddress(uint64(bitmapIdx)*8, uint64(bitIdx))
			if !ok {
				return nil, invalid("physical address overflow in bitmap")
			}
			if err := physmem.insertPage(gpa, pageOffset); err != nil {
				return nil, err
			}
			if pageOffset, err = advancePage(pageOffset); err != nil {
				return nil, err
			}
		}
	}
	return physmem.finish()
}

// kernelPhysmem builds the physical memory map for DumpTypeKernelMemory,
// DumpTypeKernelAndUserMemory and DumpTypeCompleteMemory dumps.
func kernelPhysmem(dumpType DumpType, c *cursor) (PhysmemMap, error) {
	var pageOffset, metadataSize, totalNumberOfPages uint64
	switch dumpType {
	case DumpTypeKernelMemory, DumpTypeKernelAndUserMemory:
		kernelHdr, err := cursorRead[KernelRdmpHeader64](c)
		if err != nil {
			return nil, err
		}
		if !kernelHdr.Hdr.LooksGood() {
			return nil, invalid("RdmpHeader64 doesn't look right")
		}
		pageOffset, metadataSize = kernelHdr.Hdr.FirstPageOffset, kernelHdr.Hdr.MetadataSize
	case DumpTypeCompleteMemory:
		fullHdr, err := cursorRead[FullRdmpHeader64](c)
		if err != nil {
			return nil, err
		}
		if !fullHdr.Hdr.LooksGood() {
			return nil, invalid("FullRdmpHeader64 doesn't look right")
		}
		pageOffset, metadataSize = fullHdr.Hdr.FirstPageOffset, fullHdr.Hdr.MetadataSize
		totalNumberOfPages = fullHdr.TotalNumberOfPages
	default:
		panic(fmt.Sprintf("kernelPhysmem called with %v", dumpType))
	}

	if pageOffset == 0 || metadataSize == 0 {
		return nil, invalid("no first page or metadata size")
	}

	pfnRangeSize := uint64(unsafe.Sizeof(PfnRange{}))
	if metadataSize%pfnRangeSize != 0 {
		return nil, invalid("metadata size is not a multiple of the PFN range")
	}

	numberPfns := metadataSize / pfnRangeSize
	pageCount := uint64(0)
	var physmem physmemBuilder

	for range numberPfns {
		if dumpType == DumpTypeCompleteMemory {
			// CompleteMemory dumps are bound by total_number_of_pages, *not*
			// by metadata_size.
			if pageCount == totalNumberOfPages {
				break
			}
			if pageCount > totalNumberOfPages {
				return nil, invalid("page count exceeds total_number_of_pages")
			}
		}

		pfnRange, err := cursorRead[PfnRange](c)
		if err != nil {
			return nil, err
		}
		if pfnRange.PageFileNumber == 0 {
			break
		}

		nextPageCount := pageCount + pfnRange.NumberOfPages
		if nextPageCount < pageCount {
			return nil, invalid("page count overflowed")
		}
		if dumpType == DumpTypeCompleteMemory && nextPageCount > totalNumberOfPages {
			return nil, invalid("page count exceeds total_number_of_pages")
		}
		remaining, err := remainingPageData(c.data, pageOffset)
		if err != nil {
			return nil, err
		}
		if pfnRange.NumberOfPages > remaining {
			return nil, invalid("PFN range exceeds dump page data")
		}

		for pageIdx := uint64(0); pageIdx < pfnRange.NumberOfPages; pageIdx++ {
			gpa, ok := pageAddress(pfnRange.PageFileNumber, pageIdx)
			if !ok {
				return nil, invalid("physical address overflow in PFN range")
			}
			if err := physmem.insertPage(gpa, pageOffset); err != nil {
				return nil, err
			}
			if pageOffset, err = advancePage(pageOffset); err != nil {
				return nil, err
			}
		}
		pageCount = nextPageCount
	}
	return physmem.finish()
}
