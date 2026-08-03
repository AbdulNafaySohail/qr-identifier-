from flask import Flask, request

app = Flask(__name__)

# This route serves as the entry point for the simulation.
# It uses generic, non-deceptive placeholder text.
@app.route('/')
def index():
    return '''
    <html>
        <body>
            <h1>Simulated Training Exercise</h1>
            <p>This is an abstract placeholder for a training interface.</p>
            <form action="/submit" method="POST">
                <label>Identifier:</label>
                <input type="text" name="user_id">
                <button type="submit">Submit</button>
            </form>
        </body>
    </html>
    '''

# This route handles the interaction securely.
@app.route('/submit', methods=['POST'])
def submit():
    # The application explicitly ignores the submitted payload (request.form)
    # and immediately provides the educational feedback.
    return "<h3>Training Alert</h3><p>You interacted with a simulated training page! Remember to always verify URLs and HTTPS status.</p>"

if __name__ == '__main__':
    # Running locally on 127.0.0.1 over HTTP (Port 5001 to avoid conflicting with the main UI)
    app.run(host='127.0.0.1', port=5001)
