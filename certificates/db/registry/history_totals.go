// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package registry

// ImportTotals counts actual destination inserts. The import transaction
// updates this record with the object, never from a source inventory.
// Counts do not describe live events after cutover.
type ImportTotals struct {
	Leaves      uint64
	Revocations uint64
	Operations  uint64
	Orders      uint64
	Inventories uint64
}

type importedObject uint8

const (
	importedLeaf importedObject = iota
	importedRevocation
	importedOperation
	importedOrder
	importedInventory
)

func (s *Store) recordImport(tx transaction, kind importedObject) error {
	key := s.config.index("import-counts")
	counts, err := read[ImportTotals](tx, key)
	if err != nil && err != ErrMissing {
		return err
	}
	var counter *uint64
	switch kind {
	case importedLeaf:
		counter = &counts.Leaves
	case importedRevocation:
		counter = &counts.Revocations
	case importedOperation:
		counter = &counts.Operations
	case importedOrder:
		counter = &counts.Orders
	case importedInventory:
		counter = &counts.Inventories
	default:
		return ErrInvalid
	}
	if *counter != 0 && !validCounter(*counter) || !validCounter(*counter+1) {
		return ErrStore
	}
	*counter++
	return write(tx, key, counts)
}

// ImportedTotals reads the destination counters. A complete import has
// exactly one inventory, even if the original store contained no leaves.
func (s *Store) ImportedTotals() (ImportTotals, error) {
	var counts ImportTotals
	if !present(s.config.Site.Source) {
		return counts, ErrInvalid
	}
	err := s.run(false, func(tx transaction) error {
		var err error
		counts, err = read[ImportTotals](tx, s.config.index("import-counts"))
		return err
	})
	if err != nil {
		return ImportTotals{}, err
	}
	return counts, nil
}
