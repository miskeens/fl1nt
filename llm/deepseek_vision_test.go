package llm

import "testing"

func TestDeepSeekImageCapability(t *testing.T) {
	r := &Router{registry: NewModelRegistry(nil)}
	for _, tc := range []struct {
		model         string
		wantDowngrade bool
	}{
		{model: "deepseek-flash", wantDowngrade: false},
		{model: "deepseek-v4-flash", wantDowngrade: false},
		{model: "deepseek-v4-flash-vision-exp", wantDowngrade: false},
		{model: "deepseek-v4-pro", wantDowngrade: true},
	} {
		t.Run(tc.model, func(t *testing.T) {
			meta, found := r.registry.ResolveLocal(tc.model)
			if !found || meta.Capabilities == nil {
				t.Fatalf("ResolveLocal(%q) = (%+v, %t), want known capabilities", tc.model, meta, found)
			}
			req := ChatRequest{Messages: []Message{{
				Role: "user",
				ContentBlocks: []ContentBlock{
					{Type: "image", MediaType: "image/png", ImageB64: toolImgB64},
				},
			}}}
			if err := r.prepareRequest(t.Context(), &req, tc.model); err != nil {
				t.Fatalf("prepareRequest(%q) = %v, want nil", tc.model, err)
			}
			if req.VisionDowngrade != tc.wantDowngrade {
				t.Errorf("prepareRequest(%q) VisionDowngrade = %t, want %t", tc.model, req.VisionDowngrade, tc.wantDowngrade)
			}
		})
	}
}
