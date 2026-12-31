//go:build mysql

package mysql

import (
	"fmt"
	"io"
	"unicode"
)

func validateTableName(table *string) error {

	if *table == "" {
		*table = DefaultTable
	}

	if len(*table) == 0 || len(*table) > 64 {
		return fmt.Errorf("invalid mysql table name %q: must be between 1 and 64 characters", *table)
	}

	for _, r := range *table {
		if !unicode.IsLetter(r) && !unicode.IsDigit(r) && r != '_' {
			return fmt.Errorf("invalid mysql table name %q: only letters, digits, and underscores are allowed", *table)
		}
	}

	return nil

}
func writeCreateTableSQL(table string, writer io.Writer) error {

	if _, err := fmt.Fprintf(writer, schemaTemplate, table); err != nil {
		return err
	}

	return nil
}

func writeDropTableSQL(table string, writer io.Writer) error {

	if _, err := fmt.Fprintf(writer, "DROP TABLE IF EXISTS `%s`;\n", table); err != nil {
		return err
	}

	return nil
}
