package GoSNMPServer

import (
	"strconv"
	"strings"

	"github.com/gosnmp/gosnmp"
	"github.com/pkg/errors"
)

func getPktContextOrCommunity(i *gosnmp.SnmpPacket) string {
	if i.Version == gosnmp.Version3 {
		return i.ContextName
	} else {
		return i.Community
	}
}

func copySnmpPacket(i *gosnmp.SnmpPacket) gosnmp.SnmpPacket {
	var ret gosnmp.SnmpPacket = *i
	if i.SecurityParameters != nil {
		ret.SecurityParameters = i.SecurityParameters.Copy()
	}
	return ret
}

type ByteString []int
type ByteStringCompareResult int

const ByteStringCompareResultEqual = 0
const ByteStringCompareResultLessThen = -1
const ByteStringCompareResultGreaterThen = 1

func compareByteString(arr1, arr2 ByteString) ByteStringCompareResult {
	minLength := len(arr1)
	if len(arr2) < minLength {
		minLength = len(arr2)
	}

	for i := 0; i < minLength; i++ {
		if arr1[i] < arr2[i] {
			return ByteStringCompareResultLessThen
		} else if arr1[i] > arr2[i] {
			return ByteStringCompareResultGreaterThen
		}
	}

	if len(arr1) < len(arr2) {
		return ByteStringCompareResultLessThen
	} else if len(arr1) > len(arr2) {
		return ByteStringCompareResultGreaterThen
	}

	return ByteStringCompareResultEqual
}

// Fix BUG: When converting certain byte values to the rune type,
// some byte values may not be represented correctly because the rune type represents a Unicode character.
// This can cause byte values to become unpredictable or incorrect after conversion.
func oidToByteString(oid string) ByteString {
	xi := strings.Split(oid, ".")
	out := []int{}
	for id, each := range xi {
		if each == "" {
			if id == 0 {
				continue
			} else {
				panic(errors.Errorf("oidToByteString not valid id. value=%v", oid))
			}

		}
		i, err := strconv.ParseInt(each, 10, 32)
		if err != nil {
			panic(err)
		}
		out = append(out, int(i))
	}
	return ByteString(out)
}

// IsValidObjectIdentifier will check an oid string is valid oid
// Deprecated: instead use VerifyOid.
func IsValidObjectIdentifier(oid string) bool {
	return VerifyOid(oid) == nil
}

// VerifyOid checks that each OID arc is a decimal uint32.
func VerifyOid(oid string) error {
	_, err := oidKey(oid)
	return err
}
