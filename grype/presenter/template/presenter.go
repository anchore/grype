package template

import (
	"fmt"
	"io"
	"os"
	"reflect"
	"text/template"

	"github.com/Masterminds/sprig/v3"

	"github.com/anchore/clio"
	"github.com/anchore/go-homedir"
	"github.com/anchore/grype/grype/presenter/models"
)

// Presenter is an implementation of presenter.Presenter that formats output according to a user-provided Go text template.
type Presenter struct {
	id                 clio.Identification
	document           models.Document
	pathToTemplateFile string
	template           *template.Template
}

// NewPresenter returns a new template.Presenter.
func NewPresenter(pb models.PresenterConfig, templateFile string) *Presenter {
	return &Presenter{
		id:                 pb.ID,
		document:           pb.Document,
		pathToTemplateFile: templateFile,
	}
}

// NewPresenterFromTemplate returns a new template.Presenter for a template that was already parsed with ParseFile.
func NewPresenterFromTemplate(pb models.PresenterConfig, tmpl *template.Template) *Presenter {
	return &Presenter{
		id:       pb.ID,
		document: pb.Document,
		template: tmpl,
	}
}

// Present creates output using a user-supplied Go template.
func (pres *Presenter) Present(output io.Writer) error {
	tmpl := pres.template
	if tmpl == nil {
		var err error
		tmpl, err = ParseFile(pres.pathToTemplateFile)
		if err != nil {
			return err
		}
	}

	if err := tmpl.Execute(output, pres.document); err != nil {
		return fmt.Errorf("unable to execute supplied template: %w", err)
	}

	return nil
}

// ParseFile reads and parses a user-supplied Go template file.
func ParseFile(templateFile string) (*template.Template, error) {
	expandedPathToTemplateFile, err := homedir.Expand(templateFile)
	if err != nil {
		return nil, fmt.Errorf("unable to expand path %q", templateFile)
	}

	templateContents, err := os.ReadFile(expandedPathToTemplateFile)
	if err != nil {
		return nil, fmt.Errorf("unable to get output template: %w", err)
	}

	templateName := expandedPathToTemplateFile
	tmpl, err := template.New(templateName).Funcs(FuncMap).Parse(string(templateContents))
	if err != nil {
		return nil, fmt.Errorf("unable to parse template: %w", err)
	}

	return tmpl, nil
}

// FuncMap is a function that returns template.FuncMap with custom functions available to template authors.
var FuncMap = func() template.FuncMap {
	f := sprig.HermeticTxtFuncMap()
	f["getLastIndex"] = func(collection any) int {
		if v := reflect.ValueOf(collection); v.Kind() == reflect.Slice {
			return v.Len() - 1
		}

		return 0
	}
	f["byMatchName"] = func(collection any) any {
		matches, ok := collection.([]models.Match)
		if !ok {
			return collection
		}

		models.SortMatches(matches, models.SortByPackage)
		return matches
	}
	return f
}()
