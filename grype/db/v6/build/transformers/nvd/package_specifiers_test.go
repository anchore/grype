package nvd

import (
	"testing"

	"github.com/stretchr/testify/assert"

	db "github.com/anchore/grype/grype/db/v6"
)

func TestPackageSpecifiers(t *testing.T) {
	tests := []struct {
		name string
		cpe  db.Cpe
		want []string
	}{
		{
			name: "curated lookup entry",
			cpe:  db.Cpe{Part: "a", Vendor: "apache", Product: "tomcat-coyote", TargetSoftware: "maven"},
			want: []string{"org.apache.tomcat:tomcat-coyote", "org.apache.tomcat:coyote"},
		},
		{
			name: "spring framework",
			cpe:  db.Cpe{Part: "a", Vendor: "org.springframework", Product: "spring-beans", TargetSoftware: "maven"},
			want: []string{"org.springframework:spring-beans"},
		},
		{
			name: "spring project with its own group id",
			cpe:  db.Cpe{Part: "a", Vendor: "org.springframework.security", Product: "spring-security-core", TargetSoftware: "maven"},
			want: []string{"org.springframework.security:spring-security-core"},
		},
		{
			name: "micrometer",
			cpe:  db.Cpe{Part: "a", Vendor: "io.micrometer", Product: "micrometer-core", TargetSoftware: "maven"},
			want: []string{"io.micrometer:micrometer-core"},
		},
		{
			name: "reactor netty",
			cpe:  db.Cpe{Part: "a", Vendor: "io.projectreactor.netty", Product: "reactor-netty-http", TargetSoftware: "maven"},
			want: []string{"io.projectreactor.netty:reactor-netty-http"},
		},
		{
			name: "spring group id without the maven target",
			cpe:  db.Cpe{Part: "a", Vendor: "org.springframework", Product: "spring-beans"},
		},
		{
			name: "unrelated group id sharing the prefix",
			cpe:  db.Cpe{Part: "a", Vendor: "org.springframeworkx", Product: "thing", TargetSoftware: "maven"},
		},
		{
			name: "nvd style spring cpe",
			cpe:  db.Cpe{Part: "a", Vendor: "vmware", Product: "spring_framework"},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var got []string
			for _, s := range packageSpecifiers(tt.cpe) {
				assert.Equal(t, "java-archive", s.Ecosystem)
				got = append(got, s.Name)
			}
			assert.ElementsMatch(t, tt.want, got)
		})
	}
}
