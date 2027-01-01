//go:build !linux

package system

import "fmt"

func newHelperStageDir() (string, error) {
	return "", fmt.Errorf("helper staging requires Linux")
}
