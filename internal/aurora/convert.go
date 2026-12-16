package aurora

import (
	pb "github.com/flaron-cdn/flaron/internal/config/pb"
)

// RuleSetFromProto converts a protobuf AuroraRuleSet to the runtime type.
func RuleSetFromProto(p *pb.AuroraRuleSet) *RuleSet {
	rs := &RuleSet{
		Domain: p.Domain,
		Rules:  make([]*Rule, 0, len(p.Rules)),
	}
	for _, pr := range p.Rules {
		rs.Rules = append(rs.Rules, ruleFromProto(pr))
	}
	return rs
}

func ruleFromProto(p *pb.AuroraRule) *Rule {
	r := &Rule{
		ID:       p.Id,
		Name:     p.Name,
		Position: p.Position,
		Enabled:  p.Enabled,
	}

	r.Conditions = make([]Condition, 0, len(p.Conditions))
	for _, pc := range p.Conditions {
		r.Conditions = append(r.Conditions, Condition{
			Field:    Field(pc.Field),
			Operator: Operator(pc.Operator),
			Value:    pc.Value,
			Negate:   pc.Negate,
		})
	}

	r.Actions = make([]Action, 0, len(p.Actions))
	for _, pa := range p.Actions {
		a := Action{
			Type:        ActionType(pa.Type),
			URL:         pa.Url,
			Status:      int(pa.Status),
			Path:        pa.Path,
			Body:        pa.Body,
			ContentType: pa.ContentType,
			Target:      pa.Target,
			HeaderNames: pa.HeaderNames,
			Input:       pa.Input,
			Output:      pa.Output,
			SecretKey:   pa.SecretKey,
			Algorithm:   pa.Algorithm,
			Length:      int(pa.Length),
		}
		if len(pa.Headers) > 0 {
			a.Headers = pa.Headers
		}
		if len(pa.Claims) > 0 {
			a.Claims = pa.Claims
		}
		if len(pa.Config) > 0 {
			a.Config = pa.Config
		}
		r.Actions = append(r.Actions, a)
	}

	return r
}

// RuleSetToProto converts the runtime type to a protobuf AuroraRuleSet.
func RuleSetToProto(rs *RuleSet) *pb.AuroraRuleSet {
	p := &pb.AuroraRuleSet{
		Domain: rs.Domain,
		Rules:  make([]*pb.AuroraRule, 0, len(rs.Rules)),
	}
	for _, r := range rs.Rules {
		p.Rules = append(p.Rules, ruleToProto(r))
	}
	return p
}

func ruleToProto(r *Rule) *pb.AuroraRule {
	p := &pb.AuroraRule{
		Id:       r.ID,
		Name:     r.Name,
		Position: r.Position,
		Enabled:  r.Enabled,
	}

	p.Conditions = make([]*pb.AuroraCondition, 0, len(r.Conditions))
	for _, c := range r.Conditions {
		p.Conditions = append(p.Conditions, &pb.AuroraCondition{
			Field:    string(c.Field),
			Operator: string(c.Operator),
			Value:    c.Value,
			Negate:   c.Negate,
		})
	}

	p.Actions = make([]*pb.AuroraAction, 0, len(r.Actions))
	for _, a := range r.Actions {
		pa := &pb.AuroraAction{
			Type:        string(a.Type),
			Url:         a.URL,
			Status:      int32(a.Status),
			Path:        a.Path,
			Body:        a.Body,
			ContentType: a.ContentType,
			Target:      a.Target,
			HeaderNames: a.HeaderNames,
			Input:       a.Input,
			Output:      a.Output,
			SecretKey:   a.SecretKey,
			Algorithm:   a.Algorithm,
			Length:      int32(a.Length),
		}
		if len(a.Headers) > 0 {
			pa.Headers = a.Headers
		}
		if len(a.Claims) > 0 {
			pa.Claims = a.Claims
		}
		if len(a.Config) > 0 {
			pa.Config = a.Config
		}
		p.Actions = append(p.Actions, pa)
	}

	return p
}

// MapFromProto converts a protobuf AuroraMapEntry to the runtime type.
func MapFromProto(p *pb.AuroraMapEntry) *AuroraMap {
	return &AuroraMap{
		ID:      p.Id,
		Domain:  p.Domain,
		Name:    p.Name,
		Entries: p.Entries,
	}
}
