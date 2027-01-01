package aws

import (
	"context"
	"encoding/json"
	"encoding/xml"
	"errors"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/Vasant18/Kestrel/internal/aws/policy"
	"github.com/Vasant18/Kestrel/internal/datascan"
	"github.com/Vasant18/Kestrel/internal/fetch"
	"github.com/Vasant18/Kestrel/internal/model"
)

const (
	maxBuckets = 10_000

	allUsers      = "http://acs.amazonaws.com/groups/global/AllUsers"
	signedInUsers = "http://acs.amazonaws.com/groups/global/AuthenticatedUsers"
)

// bucketName covers the older names of us-east-1, which may hold capitals.
var bucketName = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{1,254}$`)

type publicBlock struct {
	BlockACLs       bool `xml:"BlockPublicAcls"`
	IgnoreACLs      bool `xml:"IgnorePublicAcls"`
	BlockPolicy     bool `xml:"BlockPublicPolicy"`
	RestrictBuckets bool `xml:"RestrictPublicBuckets"`
}

func (p publicBlock) all() bool {
	return p.BlockACLs && p.IgnoreACLs && p.BlockPolicy && p.RestrictBuckets
}

func (s *scan) readAccountBlock(ctx context.Context) {
	var block publicBlock
	q := request{op: "s3control:GetPublicAccessBlock", region: s.region, account: s.account,
		header: http.Header{"X-Amz-Account-Id": {s.account}}}
	err := s.client.xml(ctx, q, &block)
	switch {
	case fetch.CodeOf(err) == "NoSuchPublicAccessBlockConfiguration":
		block = publicBlock{}
	case err != nil:
		s.fail("s3control:GetPublicAccessBlock", "accounts", s.account, err)
		return
	}
	s.accountBlock = &block
	s.b.Set(s.accountNode, model.PropPublicAccessBlock, block.all())
}

// s3 sends a request about one bucket to its region. A bucket in another region
// answers with where it is; the request is signed again for that region. It
// returns the region that answered.
func (s *scan) s3(ctx context.Context, q request) ([]byte, string, error) {
	data, header, err := s.client.do(ctx, q)
	if err != nil {
		code := fetch.CodeOf(err)
		var e *fetch.Error
		moved := errors.As(err, &e) && (e.Status == http.StatusMovedPermanently || code == "PermanentRedirect" || code == "AuthorizationHeaderMalformed")
		if moved {
			if region := header.Get("X-Amz-Bucket-Region"); region != q.region && regionName.MatchString(region) {
				q.region = region
				data, _, err = s.client.do(ctx, q)
			}
		}
	}
	return data, q.region, err
}

type bucketFacts struct {
	name, created, region string

	block       *publicBlock
	statusKnown bool
	isPublic    bool
	policy      string
	policyKnown bool
	aclKnown    bool
	aclEveryone bool
	aclSignedIn bool

	encryptionKnown, encrypted bool
	algorithm, key             string

	versionKnown, versioned bool
	loggingKnown, logging   bool

	sample *datascan.Result
}

func (s *scan) listBuckets(ctx context.Context) ([]bucketFacts, error) {
	var out []bucketFacts
	err := pages(ctx, func(token string) (string, error) {
		query := url.Values{"max-buckets": {"1000"}}
		if token != "" {
			query.Set("continuation-token", token)
		}
		var page struct {
			Buckets []struct {
				Name    string `xml:"Name"`
				Created string `xml:"CreationDate"`
				Region  string `xml:"BucketRegion"`
			} `xml:"Buckets>Bucket"`
			Next string `xml:"ContinuationToken"`
		}
		if err := s.client.xml(ctx, request{op: "s3:ListBuckets", region: s.region, query: query}, &page); err != nil {
			return "", err
		}
		for _, b := range page.Buckets {
			if !bucketName.MatchString(b.Name) {
				s.gaps.Say("a bucket with a name that can not be used in an address was not read")
				continue
			}
			region := b.Region
			if !regionName.MatchString(region) {
				region = ""
			}
			out = append(out, bucketFacts{name: b.Name, created: b.Created, region: region})
		}
		if len(out) > maxBuckets {
			return "", errors.New("there are more buckets than are read")
		}
		return page.Next, nil
	})
	return out[:min(len(out), maxBuckets)], err
}

// bucketRegion asks where a bucket is.
func (s *scan) bucketRegion(ctx context.Context, name string) string {
	data, _, err := s.s3(ctx, request{op: "s3:GetBucketLocation", region: s.region, args: []string{name}})
	var out struct {
		Value string `xml:",chardata"`
	}
	if err == nil {
		err = unmarshalXML(data, &out)
	}
	if err != nil {
		s.fail("s3:GetBucketLocation", "buckets", name, err)
		return ""
	}
	switch v := strings.TrimSpace(out.Value); {
	case v == "":
		return "us-east-1"
	case v == "EU":
		return "eu-west-1"
	case regionName.MatchString(v):
		return v
	}
	return ""
}

func (s *scan) readBucket(ctx context.Context, b bucketFacts) bucketFacts {
	if b.region == "" {
		b.region = s.bucketRegion(ctx, b.name)
	}
	region := b.region
	if region == "" {
		region = s.region
	}
	asked := region
	// read returns whether there was an answer. absent is the code that means the
	// setting is not there, which is an answer too.
	read := func(op, absent string) (data []byte, there, known bool) {
		data, moved, err := s.s3(ctx, request{op: op, region: region, args: []string{b.name}})
		region = moved
		if err != nil {
			if absent != "" && fetch.CodeOf(err) == absent {
				return nil, false, true
			}
			s.fail(op, "buckets", b.name, err)
			return nil, false, false
		}
		return data, true, true
	}
	decode := func(op string, data []byte, into any) bool {
		if err := unmarshalXML(data, into); err != nil {
			s.fail(op, "buckets", b.name, err)
			return false
		}
		return true
	}

	if data, there, known := read("s3:GetPublicAccessBlock", "NoSuchPublicAccessBlockConfiguration"); known {
		var block publicBlock
		if !there || decode("s3:GetPublicAccessBlock", data, &block) {
			b.block = &block
		}
	}
	if data, there, known := read("s3:GetBucketPolicyStatus", "NoSuchBucketPolicy"); known {
		var status struct {
			Public string `xml:"IsPublic"`
		}
		if !there || decode("s3:GetBucketPolicyStatus", data, &status) {
			b.statusKnown, b.isPublic = true, strings.EqualFold(status.Public, "true")
		}
	}
	if data, there, known := read("s3:GetBucketPolicy", "NoSuchBucketPolicy"); known {
		b.policyKnown = true
		if there {
			b.policy = string(data)
		}
	}
	if data, _, known := read("s3:GetBucketAcl", ""); known {
		var acl struct {
			XMLName xml.Name `xml:"AccessControlPolicy"`
			Grants  []struct {
				URI string `xml:"Grantee>URI"`
			} `xml:"AccessControlList>Grant"`
		}
		if decode("s3:GetBucketAcl", data, &acl) {
			b.aclKnown = true
			for _, g := range acl.Grants {
				b.aclEveryone = b.aclEveryone || g.URI == allUsers
				b.aclSignedIn = b.aclSignedIn || g.URI == signedInUsers
			}
		}
	}
	if data, there, known := read("s3:GetBucketEncryption", "ServerSideEncryptionConfigurationNotFoundError"); known {
		var out struct {
			Algorithm string `xml:"Rule>ApplyServerSideEncryptionByDefault>SSEAlgorithm"`
			Key       string `xml:"Rule>ApplyServerSideEncryptionByDefault>KMSMasterKeyID"`
		}
		if !there || decode("s3:GetBucketEncryption", data, &out) {
			b.encryptionKnown, b.encrypted = true, out.Algorithm != ""
			b.algorithm, b.key = out.Algorithm, out.Key
		}
	}
	if data, _, known := read("s3:GetBucketVersioning", ""); known {
		var out struct {
			Status string `xml:"Status"`
		}
		if decode("s3:GetBucketVersioning", data, &out) {
			b.versionKnown, b.versioned = true, out.Status == "Enabled"
		}
	}
	if data, _, known := read("s3:GetBucketLogging", ""); known {
		var out struct {
			Target string `xml:"LoggingEnabled>TargetBucket"`
		}
		if decode("s3:GetBucketLogging", data, &out) {
			b.loggingKnown, b.logging = true, out.Target != ""
		}
	}
	if s.sampleData {
		b.sample = s.sampleBucket(ctx, b.name, region)
	}
	// Without any answer the region stays unknown.
	if b.region != "" || region != asked || b.aclKnown || b.policyKnown {
		b.region = region
	}
	return b
}

// sampleBucket reads the start of some objects and keeps only what kind of data
// was found.
func (s *scan) sampleBucket(ctx context.Context, name, region string) *datascan.Result {
	var objects []datascan.Object
	archived := 0
	err := pages(ctx, func(token string) (string, error) {
		query := url.Values{"max-keys": {"1000"}, "encoding-type": {"url"}}
		if token != "" {
			query.Set("continuation-token", token)
		}
		data, moved, err := s.s3(ctx, request{op: "s3:ListObjectsV2", region: region, args: []string{name}, query: query})
		if err != nil {
			return "", err
		}
		region = moved
		var page struct {
			Contents []struct {
				Key   string `xml:"Key"`
				Size  int64  `xml:"Size"`
				Class string `xml:"StorageClass"`
			} `xml:"Contents"`
			Truncated bool   `xml:"IsTruncated"`
			Next      string `xml:"NextContinuationToken"`
		}
		if err := unmarshalXML(data, &page); err != nil {
			return "", err
		}
		for _, o := range page.Contents {
			key, err := url.QueryUnescape(o.Key)
			if err != nil || key == "" {
				continue
			}
			// An archived object can not be read without restoring it first.
			if o.Class == "GLACIER" || o.Class == "DEEP_ARCHIVE" {
				archived++
				continue
			}
			objects = append(objects, datascan.Object{Name: key, Size: o.Size})
		}
		if !page.Truncated || len(objects) >= datascan.MaxListed {
			return "", nil
		}
		return page.Next, nil
	})
	if err != nil {
		s.fail("s3:ListObjectsV2", "buckets", name, err)
		return nil
	}
	result := datascan.Sample(ctx, objects[:min(len(objects), datascan.MaxListed)], func(ctx context.Context, key string, n int) ([]byte, error) {
		data, _, err := s.s3(ctx, request{op: "s3:GetObject", region: region, args: []string{name, key},
			header: http.Header{"Range": {"bytes=0-" + strconv.Itoa(n-1)}}})
		return data, err
	})
	result.Skipped += archived
	if result.Failed > 0 {
		s.fail("s3:GetObject", "buckets", name, result.Err)
	}
	return &result
}

func (s *scan) readBuckets(ctx context.Context) {
	found, err := s.listBuckets(ctx)
	if err != nil {
		s.fail("s3:ListBuckets", "accounts", s.account, err)
	}
	for _, b := range gather(ctx, found, s.readBucket) {
		if b.name != "" {
			s.addBucket(b)
		}
	}
}

func (s *scan) addBucket(b bucketFacts) {
	arn := "arn:" + s.client.part.name + ":s3:::" + b.name
	p := map[string]any{}
	setTime(p, model.PropCreatedAt, b.created)
	var bucket, account publicBlock
	bucketKnown, accountKnown := b.block != nil, s.accountBlock != nil
	if bucketKnown {
		bucket = *b.block
	}
	if accountKnown {
		account = *s.accountBlock
	}
	// The block of the bucket and the block of the account both apply.
	effective := publicBlock{
		BlockACLs: bucket.BlockACLs || account.BlockACLs, IgnoreACLs: bucket.IgnoreACLs || account.IgnoreACLs,
		BlockPolicy: bucket.BlockPolicy || account.BlockPolicy, RestrictBuckets: bucket.RestrictBuckets || account.RestrictBuckets,
	}
	switch {
	case effective.all():
		p[model.PropPublicAccessBlock] = true
	case bucketKnown && accountKnown:
		p[model.PropPublicAccessBlock] = false
	}

	// Open through the access list, through the policy, through neither, or
	// unknown. A block that stops a way in answers for it.
	aclOpen, aclKnown := b.aclEveryone || b.aclSignedIn, b.aclKnown
	if effective.IgnoreACLs {
		aclOpen, aclKnown = false, true
	} else if aclOpen && !(bucketKnown && accountKnown) {
		aclOpen, aclKnown = false, false
	}
	policyOpen, policyKnown := b.isPublic, b.statusKnown
	if effective.RestrictBuckets {
		policyOpen, policyKnown = false, true
	} else if policyOpen && !(bucketKnown && accountKnown) {
		policyOpen, policyKnown = false, false
	}
	switch {
	case aclOpen || policyOpen:
		p[model.PropPublic] = true
		reason := "its policy lets anyone in"
		switch {
		case aclOpen && b.aclEveryone:
			reason = "its access list lets everyone in"
		case aclOpen:
			reason = "its access list lets any AWS account in"
		}
		p[model.PropExposureReason] = reason
	case aclKnown && policyKnown:
		p[model.PropPublic] = false
	}

	if b.policyKnown {
		var list []rawStatement
		ok := true
		if b.policy != "" {
			list, ok = statements(b.policy)
		}
		if ok {
			// Two made-up keys: a statement has to cover every object.
			objects := []string{arn + "/\x00", arn + "/a/\x00b"}
			if required, known := requiresTLS(list, []string{"s3:GetObject", "s3:PutObject"}, objects); known {
				p[model.PropTLSRequired] = required
			}
		}
	}
	if b.encryptionKnown {
		p[model.PropEncrypted] = b.encrypted
	}
	if b.versionKnown {
		p[model.PropVersioned] = b.versioned
	}
	if b.loggingKnown {
		p[model.PropLogging] = b.logging
	}
	if audit := slices.Contains(s.auditBuckets, b.name); audit || s.trailsListed {
		p[model.PropAWSAuditLogBucket] = audit
	}

	if public, known := p[model.PropPublic].(bool); known {
		p[model.PropExposed] = public
	}
	id := s.node(model.NodeBucket, arn, b.name, b.region, "AWS::S3::Bucket", p)
	// A public bucket has an address anyone can ask.
	if public, _ := p[model.PropPublic].(bool); public {
		s.expose(id, []string{"tcp/443"})
	}

	resource := policy.Resource{Node: id, ARN: arn, Account: s.account, Type: model.NodeBucket,
		ACLPublic: aclOpen, BlockACL: effective.IgnoreACLs, BlockAll: effective.RestrictBuckets,
		Unread: !b.policyKnown || !aclKnown}
	if b.policy != "" {
		if d, ok := s.document(b.policy, "buckets", b.name); ok {
			resource.Policy = d
		} else {
			resource.Unread = true
		}
	}
	if b.encryptionKnown && b.encrypted {
		kms := strings.HasPrefix(b.algorithm, "aws:kms")
		key := b.key
		if kms && key == "" {
			key = "alias/aws/s3"
		}
		if kms {
			resource.KeyForData = s.usesKey(id, b.region, key)
		} else {
			s.b.Set(id, model.PropCustomerKey, false)
		}
	}
	s.resources = append(s.resources, resource)
	if b.sample != nil {
		b.sample.Add(s.b, id)
	}
}

// parseJSON reads a policy kept as text inside a JSON answer.
func parseJSON(text string, into any) error {
	if json.Unmarshal([]byte(text), into) != nil {
		return errUnreadable
	}
	return nil
}
