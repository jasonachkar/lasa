package authz

import (
	"encoding/binary"
	"fmt"
)

// Linux kernel POSIX ACL xattr binary constants (uapi/linux/posix_acl_xattr.h).
const (
	posixACLXattrVersion = 0x0002
	aclTagUserObj        = 0x01
	aclTagUser           = 0x02
	aclTagGroupObj       = 0x04
	aclTagGroup          = 0x08
	aclTagMask           = 0x10
	aclTagOther          = 0x20
	maxACLEntries        = 512
)

// ParsePOSIXACLXattr parses the raw little-endian binary payload of Linux
// `system.posix_acl_access` or `system.posix_acl_default` extended attributes
// without invoking getfacl or any subprocess.
func ParsePOSIXACLXattr(raw []byte, isDefault bool) ([]ACLEntry, error) {
	if len(raw) < 4 {
		return nil, fmt.Errorf("posix acl xattr too short (%d bytes)", len(raw))
	}
	ver := binary.LittleEndian.Uint32(raw[0:4])
	if ver != posixACLXattrVersion {
		return nil, fmt.Errorf("unsupported posix acl xattr version %d", ver)
	}
	body := raw[4:]
	if len(body)%8 != 0 {
		return nil, fmt.Errorf("malformed posix acl xattr body length %d", len(body))
	}
	count := len(body) / 8
	if count > maxACLEntries {
		return nil, fmt.Errorf("posix acl entry count %d exceeds cap %d", count, maxACLEntries)
	}
	out := make([]ACLEntry, 0, count)
	for i := 0; i < count; i++ {
		off := i * 8
		tagRaw := binary.LittleEndian.Uint16(body[off : off+2])
		permRaw := binary.LittleEndian.Uint16(body[off+2 : off+4])
		idRaw := binary.LittleEndian.Uint32(body[off+4 : off+8])
		var tag ACLTag
		switch tagRaw {
		case aclTagUserObj:
			tag = ACLUserObj
		case aclTagUser:
			tag = ACLUser
		case aclTagGroupObj:
			tag = ACLGroupObj
		case aclTagGroup:
			tag = ACLGroup
		case aclTagMask:
			tag = ACLMask
		case aclTagOther:
			tag = ACLOther
		default:
			return nil, fmt.Errorf("unknown posix acl tag 0x%x", tagRaw)
		}
		entry := ACLEntry{
			Tag:     tag,
			Perms:   uint8(permRaw & 0o7),
			Default: isDefault,
		}
		if tag == ACLUser || tag == ACLGroup {
			entry.ID = idRaw
		}
		out = append(out, entry)
	}
	return out, nil
}

// EncodePOSIXACLXattr encodes ACL entries into the Linux kernel v2 binary xattr format.
func EncodePOSIXACLXattr(entries []ACLEntry) []byte {
	buf := make([]byte, 4+len(entries)*8)
	binary.LittleEndian.PutUint32(buf[0:4], posixACLXattrVersion)
	for i, e := range entries {
		off := 4 + i*8
		var tag uint16
		id := uint32(0xffffffff)
		switch e.Tag {
		case ACLUserObj:
			tag = aclTagUserObj
		case ACLUser:
			tag = aclTagUser
			id = e.ID
		case ACLGroupObj:
			tag = aclTagGroupObj
		case ACLGroup:
			tag = aclTagGroup
			id = e.ID
		case ACLMask:
			tag = aclTagMask
		case ACLOther:
			tag = aclTagOther
		}
		binary.LittleEndian.PutUint16(buf[off:off+2], tag)
		binary.LittleEndian.PutUint16(buf[off+2:off+4], uint16(e.Perms&0o7))
		binary.LittleEndian.PutUint32(buf[off+4:off+8], id)
	}
	return buf
}
