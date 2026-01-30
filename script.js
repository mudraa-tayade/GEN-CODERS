const pdfInput = document.getElementById("pdfInput");
const analyzeBtn = document.getElementById("analyzeBtn");
const jobInput = document.getElementById("jobInput");
const urlInput = document.getElementById("urlInput");
const emailInput = document.getElementById("emailInput");

const resultsModal = document.getElementById("resultsModal");
const scoreCircle = document.getElementById("scoreCircle");
const riskLabel = document.getElementById("riskLabel");
const findingsList = document.getElementById("findingsList");
const ring = document.getElementById("scoreRing");

// ============================
// RAILWAY BACKEND URL
// ============================
const API = "http://127.0.0.1:8080";


function openResultModal(){
  resultsModal.classList.remove("hidden");
}

function renderResult(data){

  const circumference = 502.6;
  const offset = circumference - (data.risk_score/100)*circumference;
  ring.style.strokeDashoffset = offset;

  scoreCircle.innerText = data.risk_score + "%";
  riskLabel.innerText = data.status;

  if(data.signal==="red"){
    ring.style.stroke="red";
    riskLabel.style.color="red";
  }

  if(data.signal==="yellow"){
    ring.style.stroke="yellow";
    riskLabel.style.color="yellow";
  }

  if(data.signal==="green"){
    ring.style.stroke="lime";
    riskLabel.style.color="lime";
  }

  findingsList.innerHTML = `<p>Identity: ${data.identity_status}</p>`;

  if(data.blacklisted){
    findingsList.innerHTML += `<p style="color:red;font-weight:bold;">🚨 BLACKLISTED COMPANY</p>`;
  }

  data.scam_indicators.forEach(i=>{
    findingsList.innerHTML += `<p>${i}</p>`;
  });
}

analyzeBtn.addEventListener("click", async ()=>{

  openResultModal();

  try{

    const res = await fetch(`${API}/analyze-text`,{
      method:"POST",
      headers:{"Content-Type":"application/json"},
      body:JSON.stringify({
        text:jobInput.value,
        sender_email:emailInput.value,
        company_domain:urlInput.value
      })
    });

    renderResult(await res.json());

  }catch(err){
    alert("Backend not reachable");
    console.error(err);
  }
});

pdfInput.addEventListener("change", async ()=>{

  openResultModal();

  const fd=new FormData();
  fd.append("file",pdfInput.files[0]);
  fd.append("sender_email",emailInput.value);
  fd.append("company_domain",urlInput.value);

  try{

    const res=await fetch(`${API}/analyze-pdf`,{method:"POST",body:fd});
    renderResult(await res.json());

  }catch(err){
    alert("Backend not reachable");
    console.error(err);
  }
});

// ============================
// RECRUITER VERIFICATION (NEW)
// ============================

async function verifyRecruiter(){

  const linkedin = prompt("Paste recruiter LinkedIn profile URL");

  if(!linkedin || !linkedin.includes("linkedin")){
    alert("Please paste valid LinkedIn URL");
    return;
  }

  openResultModal();

  try{

    const res = await fetch(`${API}/verify-recruiter`,{
      method:"POST",
      headers:{"Content-Type":"application/json"},
      body:JSON.stringify({
        linkedin: linkedin,
        email: emailInput.value,
        company: urlInput.value
      })
    });

    const data = await res.json();

    // reuse existing renderer
    renderResult({
      status: data.status,
      risk_score: data.risk_score,
      signal: data.signal,
      scam_indicators: data.indicators,
      identity_status: "Recruiter Check",
      blacklisted: false
    });

  }catch(err){
    alert("Recruiter verification failed");
    console.error(err);
  }
}

// ============================
// LINKEDIN REDIRECT BUTTON
// ============================

function openLinkedIn(){
  window.open("https://www.linkedin.com/jobs/", "_blank");
}



function toggleTheme(){
  document.body.classList.toggle("light");
}
