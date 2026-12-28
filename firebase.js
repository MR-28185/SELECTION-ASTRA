
import { initializeApp } from "https://www.gstatic.com/firebasejs/12.0.0/firebase-app.js";
import { getAuth } from "https://www.gstatic.com/firebasejs/12.0.0/firebase-auth.js";

const firebaseConfig = {
  apiKey: "AIzaSyAcvEeuGjWURKVNwbpPZyO9LrxblvnC33k",
  authDomain: "selection-astra.firebaseapp.com",
  projectId: "selection-astra",
  storageBucket: "selection-astra.firebasestorage.app",
  messagingSenderId: "833168413748",
  appId: "1:833168413748:web:ba5849b5c2b124bf1a6661",
  measurementId: "G-M3EMGKC918"
};

const app = initializeApp(firebaseConfig);

export const auth = getAuth(app);
