package render

import (
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/logging"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/capability"
)

func TestCapabilityErrorKeepsReasonInHTTPResponse(t *testing.T) {
	response := httptest.NewRecorder()
	loggedResponse := logging.NewResponseLogger(response)
	request := httptest.NewRequest("POST", "/sign", nil)
	Error(loggedResponse, request, capability.ToolchainUnavailable())
	if response.Code != 422 || !strings.Contains(response.Body.String(), capability.ToolchainReason) {
		t.Fatalf("status %d body %q does not preserve capability reason",
			response.Code, response.Body.String())
	}
	logged, ok := loggedResponse.Fields()["error"].(error)
	if !ok || !strings.Contains(logged.Error(), capability.ToolchainReason) {
		t.Fatalf("response log lost capability reason: %v", logged)
	}
}
