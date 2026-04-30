/**
 * ALA-3: HMAC Simulation Logic
 * Supports side-by-side Sender and Receiver simulation
 */

async function runPythonCode() {
    const msgSend = document.getElementById("msg-send").value;
    const keySend = document.getElementById("shared-key-send").value;
    const msgRecv = document.getElementById("msg-recv").value;
    const keyRecv = document.getElementById("shared-key-recv").value;
    
    const macDisplay = document.getElementById("mac-display");
    const verifyStatus = document.getElementById("verify-status");
    const output = document.getElementById("output");
    
    output.style.color = "#d1d5db"; // Reset terminal color

    try {
        let terminalText = `===== HMAC Authentication Simulator =====\n\n`;
        terminalText += `[Sender] Message: "${msgSend}"\n`;
        terminalText += `[Sender] Key: "${keySend}"\n`;
        terminalText += `[Sender] Computing HMAC-SHA256...\n`;

        const enc = new TextEncoder();
        
        // --- SENDER SIDE ---
        // Import Key for Sender
        const cryptoKeySend = await crypto.subtle.importKey(
            "raw", enc.encode(keySend),
            { name: "HMAC", hash: "SHA-256" },
            false, ["sign"]
        );

        // Sign message
        const signatureSend = await crypto.subtle.sign("HMAC", cryptoKeySend, enc.encode(msgSend));
        const hashArraySend = Array.from(new Uint8Array(signatureSend));
        const macHexSend = hashArraySend.map(b => b.toString(16).padStart(2, '0')).join('');
        
        // Update UI for Sender
        macDisplay.innerText = macHexSend;
        terminalText += `[Sender] Generated MAC: ${macHexSend}\n`;
        
        terminalText += `\n--------------------------------------------\n`;
        terminalText += ` 📡 Transmitting to Receiver... \n`;
        terminalText += `--------------------------------------------\n\n`;

        // --- RECEIVER SIDE ---
        terminalText += `[Receiver] Received Message: "${msgRecv}"\n`;
        terminalText += `[Receiver] Shared Key Used: "${keyRecv}"\n`;
        terminalText += `[Receiver] Independently re-calculating MAC...\n`;

        // Import Key for Receiver
        const cryptoKeyRecv = await crypto.subtle.importKey(
            "raw", enc.encode(keyRecv),
            { name: "HMAC", hash: "SHA-256" },
            false, ["verify", "sign"]
        );

        // Receiver calculates their own MAC to compare
        const signatureRecv = await crypto.subtle.sign("HMAC", cryptoKeyRecv, enc.encode(msgRecv));
        const hashArrayRecv = Array.from(new Uint8Array(signatureRecv));
        const macHexRecv = hashArrayRecv.map(b => b.toString(16).padStart(2, '0')).join('');

        terminalText += `[Receiver] Calculated MAC: ${macHexRecv}\n\n`;

        // Verification Logic
        const isValid = (macHexSend === macHexRecv);

        if (isValid) {
            terminalText += `✅ VERIFICATION SUCCESSFUL!\n`;
            terminalText += `The message is authentic and has not been tampered with.`;
            
            verifyStatus.className = "result-badge badge-success";
            verifyStatus.innerHTML = '<i class="fas fa-check-circle"></i> Valid (Matched)';
            output.style.color = "#10b981"; // Success green for terminal
        } else {
            terminalText += `❌ VERIFICATION FAILED!\n`;
            if (msgSend !== msgRecv) {
                terminalText += `Reason: Message content was modified during transmission.\n`;
            } else if (keySend !== keyRecv) {
                terminalText += `Reason: Secret keys do not match.\n`;
            }
            terminalText += `The message integrity cannot be guaranteed.`;
            
            verifyStatus.className = "result-badge badge-danger";
            verifyStatus.innerHTML = '<i class="fas fa-times-circle"></i> Invalid (Mismatch)';
            output.style.color = "#ef4444"; // Error red for terminal
        }

        output.innerText = terminalText;
    } catch (err) {
        output.innerText = "Error encountered during simulation:\n" + err;
        output.style.color = "#ef4444";
    }
}

// Reuse download logic
function downloadOutput() {
    const terminal = document.getElementById('terminal-wrapper');
    const prevOv = terminal.style.overflowY;
    const prevHeight = terminal.style.height;
    terminal.style.overflowY = 'visible';
    terminal.style.height = terminal.scrollHeight + 'px';

    setTimeout(() => {
        html2canvas(terminal, {
            backgroundColor: "#1e1e1e",
            scale: 2
        }).then(canvas => {
            terminal.style.overflowY = prevOv;
            terminal.style.height = prevHeight;
            let link = document.createElement('a');
            link.download = 'hmac_verification_report.png';
            link.href = canvas.toDataURL();
            link.click();
        });
    }, 150);
}
