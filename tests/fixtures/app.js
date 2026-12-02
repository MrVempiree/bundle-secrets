// Demo bundle: a Cloudinary-style secret the app's own code uses
// to sign uploads, plus a decoy random string that is never used.
const CLOUDINARY_API_SECRET = "aB3dEfGhIjKlMnOpQrStUvWxYz1234567890AbCdEf";

function signUpload(params) {
  return cloudinary.utils.api_sign_request(params, CLOUDINARY_API_SECRET);
}

function uploadPhoto(file) {
  const signature = signUpload({ timestamp: 1730000000 });
  return fetch("https://api.cloudinary.example/v1_1/demo/image/upload", {
    method: "POST",
    body: JSON.stringify({ file: file, signature: signature })
  });
}

// Decoy: high-entropy-looking string, secret-like name absent,
// never passed to any SDK / signing / auth call. Must NOT be flagged.
const welcomeMessage = "Xk9fQ2hLmN4pR7sT1vW8yZ3aB6dE0gH5jK";
console.log(welcomeMessage);
