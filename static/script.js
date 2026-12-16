let currentRole = 'user';
let currentMode = 'login';
let generatedOTP = null;
let isPhoneVerified = false;
let loggedInUser = null;

let users = JSON.parse(localStorage.getItem('collegeUsers')) || [];
let documents = JSON.parse(localStorage.getItem('collegeDocs')) || [];

function switchRole(role) {
  currentRole = role;
  document.getElementById('userTab').classList.toggle('active', role === 'user');
  document.getElementById('adminTab').classList.toggle('active', role === 'admin');
  document.getElementById('messageBox').textContent = '';

  if (role === 'admin') {
    switchMode('login');
    document.getElementById('registerPrompt').style.display = 'none';
    document.getElementById('loginPrompt').style.display = 'none';
    document.getElementById('formTitle').textContent = 'Admin Login';
    document.getElementById('adminHint').style.display = 'block';
  } else {
    document.getElementById('adminHint').style.display = 'none';
    updateFormUI();
  }
}

function switchMode(mode) {
  currentMode = mode;
  document.getElementById('messageBox').textContent = '';
  updateFormUI();
}

function updateFormUI() {
  const isRegister = currentMode === 'register' && currentRole === 'user';
  document.getElementById('nameGroup').style.display = isRegister ? 'block' : 'none';
  document.getElementById('phoneGroup').style.display = isRegister ? 'block' : 'none';
  document.getElementById('otpGroup').style.display = isRegister ? 'block' : 'none';
  
  document.getElementById('passwordGroup').style.display = isRegister ? 'none' : 'block';
  document.getElementById('newPasswordGroup').style.display = isRegister ? 'block' : 'none';
  document.getElementById('confirmPasswordGroup').style.display = isRegister ? 'block' : 'none';

  if (currentRole === 'user') {
    document.getElementById('registerPrompt').style.display = isRegister ? 'none' : 'block';
    document.getElementById('loginPrompt').style.display = isRegister ? 'block' : 'none';
  }

  document.getElementById('fullName').required = isRegister;
  document.getElementById('phone').required = isRegister;
  document.getElementById('newPassword').required = isRegister;
  document.getElementById('confirmPassword').required = isRegister;
  document.getElementById('password').required = !isRegister;

  document.getElementById('formTitle').textContent =
    currentRole === 'admin' ? 'Admin Login' : isRegister ? 'Student Registration' : 'Student Login';
  document.getElementById('submitBtn').textContent = isRegister ? 'Register' : 'Login';
}

function sendOTP() {
  const phone = document.getElementById('phone').value.trim();
  if (phone.length !== 10 || isNaN(phone)) {
    alert('Please enter a valid 10-digit phone number.');
    return;
  }
  generatedOTP = Math.floor(1000 + Math.random() * 9000).toString();
  isPhoneVerified = false;
  alert(`Your Verification OTP is: ${generatedOTP}`);
  document.getElementById('otpStatus').textContent = 'OTP sent! Check the popup alert.';
  document.getElementById('otpStatus').style.color = '#2563eb';
}

function verifyOTP() {
  const enteredOTP = document.getElementById('otpInput').value.trim();
  const statusEl = document.getElementById('otpStatus');

  if (!generatedOTP) {
    statusEl.textContent = 'Please click Send OTP first.';
    statusEl.style.color = '#dc2626';
    return;
  }

  if (enteredOTP === generatedOTP) {
    isPhoneVerified = true;
    statusEl.textContent = 'Phone number verified successfully!';
    statusEl.style.color = '#16a34a';
  } else {
    isPhoneVerified = false;
    statusEl.textContent = 'Invalid OTP. Try again.';
    statusEl.style.color = '#dc2626';
  }
}

document.getElementById('authForm').addEventListener('submit', function (e) {
  e.preventDefault();
  const email = document.getElementById('email').value.trim();
  const msgBox = document.getElementById('messageBox');

  if (currentRole === 'admin') {
    const password = document.getElementById('password').value.trim();
    if (email === 'admin@college.com' && password === 'admin123') {
      showAdminDashboard();
    } else {
      msgBox.textContent = 'Invalid Admin credentials!';
      msgBox.style.color = '#dc2626';
    }
    return;
  }

  if (currentMode === 'register') {
    const fullName = document.getElementById('fullName').value.trim();
    const phone = document.getElementById('phone').value.trim();
    const newPassword = document.getElementById('newPassword').value;
    const confirmPassword = document.getElementById('confirmPassword').value;

    if (!isPhoneVerified) {
      msgBox.textContent = 'Please verify your phone number with OTP first!';
      msgBox.style.color = '#dc2626';
      return;
    }

    if (newPassword !== confirmPassword) {
      msgBox.textContent = 'Passwords do not match!';
      msgBox.style.color = '#dc2626';
      return;
    }

    if (users.some(u => u.email === email)) {
      msgBox.textContent = 'Email already registered! Please login.';
      msgBox.style.color = '#dc2626';
      return;
    }

    users.push({ id: Date.now(), name: fullName, email, phone, password: newPassword });
    localStorage.setItem('collegeUsers', JSON.stringify(users));
    
    msgBox.textContent = 'Registration successful! Switching to login...';
    msgBox.style.color = '#16a34a';
    
    setTimeout(() => {
      document.getElementById('authForm').reset();
      isPhoneVerified = false;
      generatedOTP = null;
      document.getElementById('otpStatus').textContent = '';
      switchMode('login');
    }, 1200);
    return;
  }

  const password = document.getElementById('password').value.trim();
  const foundUser = users.find(u => u.email === email && u.password === password);
  if (foundUser) {
    loggedInUser = foundUser;
    showUserDashboard();
  } else {
    msgBox.textContent = 'Invalid email or password!';
    msgBox.style.color = '#dc2626';
  }
});

function showUserDashboard() {
  document.getElementById('authContainer').style.display = 'none';
  document.getElementById('adminDashboard').style.display = 'none';
  document.getElementById('userDashboard').style.display = 'block';
  document.getElementById('welcomeUser').textContent = `Welcome, ${loggedInUser.name}`;
  renderUserDocs();
}

document.getElementById('uploadForm').addEventListener('submit', function (e) {
  e.preventDefault();
  const title = document.getElementById('docTitle').value.trim();
  const marks = document.getElementById('docMarks').value.trim() || 'N/A';
  const fileInput = document.getElementById('docFile');
  const fileName = fileInput.files[0] ? fileInput.files[0].name : 'Document.pdf';

  documents.push({
    id: Date.now(),
    userEmail: loggedInUser.email,
    title,
    marks,
    fileName
  });

  localStorage.setItem('collegeDocs', JSON.stringify(documents));
  document.getElementById('uploadForm').reset();
  renderUserDocs();
  alert('Document uploaded successfully!');
});

function renderUserDocs() {
  const tbody = document.getElementById('userDocsTable');
  const myDocs = documents.filter(d => d.userEmail === loggedInUser.email);
  
  tbody.innerHTML = myDocs.length ? '' : '<tr><td colspan="4">No documents uploaded yet.</td></tr>';
  myDocs.forEach(doc => {
    tbody.innerHTML += `
      <tr>
        <td>${doc.title}</td>
        <td>${doc.marks}</td>
        <td>${doc.fileName}</td>
        <td><span style="color: #16a34a; font-weight: 600;">Submitted</span></td>
      </tr>
    `;
  });
}

function showAdminDashboard() {
  document.getElementById('authContainer').style.display = 'none';
  document.getElementById('userDashboard').style.display = 'none';
  document.getElementById('adminDashboard').style.display = 'block';
  renderAdminData();
}

function renderAdminData() {
  const usersTbody = document.getElementById('adminUsersTable');
  usersTbody.innerHTML = users.length ? '' : '<tr><td colspan="4">No students registered yet.</td></tr>';
  
  users.forEach(user => {
    usersTbody.innerHTML += `
      <tr>
        <td>${user.name}</td>
        <td>${user.email}</td>
        <td>${user.phone}</td>
        <td>
          <button class="action-btn edit-btn" onclick="editUser(${user.id})">Edit</button>
          <button class="action-btn delete-btn" onclick="deleteUser(${user.id})">Delete</button>
        </td>
      </tr>
    `;
  });

  const docsTbody = document.getElementById('adminDocsTable');
  docsTbody.innerHTML = documents.length ? '' : '<tr><td colspan="5">No documents uploaded by students.</td></tr>';

  documents.forEach(doc => {
    docsTbody.innerHTML += `
      <tr>
        <td>${doc.userEmail}</td>
        <td>${doc.title}</td>
        <td>${doc.marks}</td>
        <td>${doc.fileName}</td>
        <td>
          <button class="action-btn edit-btn" onclick="editDoc(${doc.id})">Edit</button>
          <button class="action-btn delete-btn" onclick="deleteDoc(${doc.id})">Delete</button>
        </td>
      </tr>
    `;
  });
}

function editUser(id) {
  const user = users.find(u => u.id === id);
  const newName = prompt('Edit Student Name:', user.name);
  const newPhone = prompt('Edit Phone Number:', user.phone);
  if (newName && newPhone) {
    user.name = newName.trim();
    user.phone = newPhone.trim();
    localStorage.setItem('collegeUsers', JSON.stringify(users));
    renderAdminData();
  }
}

function deleteUser(id) {
  if (confirm('Are you sure you want to delete this student?')) {
    const user = users.find(u => u.id === id);
    users = users.filter(u => u.id !== id);
    documents = documents.filter(d => d.userEmail !== user.email);
    localStorage.setItem('collegeUsers', JSON.stringify(users));
    localStorage.setItem('collegeDocs', JSON.stringify(documents));
    renderAdminData();
  }
}

function editDoc(id) {
  const doc = documents.find(d => d.id === id);
  const newTitle = prompt('Edit Document Title:', doc.title);
  const newMarks = prompt('Edit Marks / Score:', doc.marks);
  if (newTitle !== null && newMarks !== null) {
    doc.title = newTitle.trim() || doc.title;
    doc.marks = newMarks.trim() || doc.marks;
    localStorage.setItem('collegeDocs', JSON.stringify(documents));
    renderAdminData();
  }
}

function deleteDoc(id) {
  if (confirm('Delete this document?')) {
    documents = documents.filter(d => d.id !== id);
    localStorage.setItem('collegeDocs', JSON.stringify(documents));
    renderAdminData();
  }
}

function logout() {
  loggedInUser = null;
  document.getElementById('userDashboard').style.display = 'none';
  document.getElementById('adminDashboard').style.display = 'none';
  document.getElementById('authContainer').style.display = 'block';
  document.getElementById('authForm').reset();
  document.getElementById('messageBox').textContent = '';
}