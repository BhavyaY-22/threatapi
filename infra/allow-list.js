// T02: answers 404 at the edge for every path that is not on this list, so the
// Keycloak admin console, the master realm and the health pages are unreachable.
var ALLOWED = [
    /^\/api\/documents(\/[0-9A-Za-z-]+)?$/,
    /^\/realms\/threatapi\/protocol\/openid-connect\/[A-Za-z0-9\/_.-]+$/,
    /^\/realms\/threatapi\/login-actions\/[A-Za-z0-9\/_-]+$/,
    /^\/realms\/threatapi\/\.well-known\/openid-configuration$/,
    /^\/resources\/[A-Za-z0-9\/_.@~-]+$/
];

// "..", "//", "%2e" or ";" can make the edge and the server read a path
// differently: /realms/threatapi/../master looks allowed but is not.
// No legitimate path here needs them.
var SUSPICIOUS = /\.\.|\/\/|%|;|\\|\/\.\//;

function handler(event) {
    var uri = event.request.uri;
    var allowed = !SUSPICIOUS.test(uri) && ALLOWED.some(function (rule) { return rule.test(uri); });
    if (allowed) {
        return event.request;
    }
    return { statusCode: 404, statusDescription: 'Not Found' };
}
